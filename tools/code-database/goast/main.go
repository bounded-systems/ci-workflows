// goast serializes Go's own AST (go/parser, go/ast) to JSON, one file per source file.
//
//	goast SRC_ROOT OUT_DIR REL_PATH...
//
// Writes OUT_DIR/<rel>.json and prints one JSON line per file (index entry).
// go/types is not run: it needs the package's dependencies resolved, which a
// derivation that is only reading syntax does not have. The reflection walk
// emits {"_type": "<ast type>", <field>: ...} with line/column for positions.
package main

import (
	"encoding/json"
	"fmt"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
)

var fset = token.NewFileSet()

var posType = reflect.TypeOf(token.Pos(0))
var tokType = reflect.TypeOf(token.ILLEGAL)

func walk(v reflect.Value) interface{} {
	switch v.Kind() {
	case reflect.Interface, reflect.Ptr:
		if v.IsNil() {
			return nil
		}
		return walk(v.Elem())
	case reflect.Struct:
		out := map[string]interface{}{"_type": v.Type().Name()}
		for i := 0; i < v.NumField(); i++ {
			f := v.Type().Field(i)
			if !f.IsExported() || f.Name == "Scope" || f.Name == "Obj" || f.Name == "Unresolved" || f.Name == "Imports" {
				continue
			}
			fv := v.Field(i)
			if f.Type == posType {
				if p := token.Pos(fv.Int()); p.IsValid() {
					pos := fset.Position(p)
					out[f.Name] = map[string]int{"line": pos.Line, "col": pos.Column}
				}
				continue
			}
			out[f.Name] = walk(fv)
		}
		return out
	case reflect.Slice:
		l := make([]interface{}, 0, v.Len())
		for i := 0; i < v.Len(); i++ {
			l = append(l, walk(v.Index(i)))
		}
		return l
	case reflect.Map:
		return nil
	default:
		if v.Type() == tokType {
			return token.Token(v.Int()).String()
		}
		return v.Interface()
	}
}

func main() {
	root, outDir := os.Args[1], os.Args[2]
	for _, rel := range os.Args[3:] {
		entry := map[string]interface{}{"file": rel, "parser": "go/ast", "ok": true}
		f, err := parser.ParseFile(fset, filepath.Join(root, rel), nil, parser.ParseComments|parser.SkipObjectResolution)
		if err != nil {
			entry["ok"] = false
			entry["error"] = err.Error()
		}
		if f != nil {
			dest := filepath.Join(outDir, rel+".json")
			if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
				panic(err)
			}
			b, err := json.Marshal(walk(reflect.ValueOf(f)))
			if err != nil {
				panic(err)
			}
			if err := os.WriteFile(dest, b, 0o644); err != nil {
				panic(err)
			}
		}
		b, _ := json.Marshal(entry)
		fmt.Println(string(b))
	}
}
