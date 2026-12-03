// Data-flow from an HTTP request to an exec/subprocess sink, over an existing CPG.
// Run by run_joern.py: joern --script flow.sc --param cpgFile=X --param lang=jssrc|pythonsrc --param out=Y
// Writes JSON: one entry per query variant with the source and sink counts, the number of
// flows reachableByFlows found, and each flow as file:line:code steps. Report-only: a flow
// count of 0 is an answer, not an error.
import io.joern.dataflowengineoss.language.*
import io.shiftleft.semanticcpg.language.*

def esc(s: String): String =
  "\"" + s.flatMap {
    case '"'            => "\\\""
    case '\\'           => "\\\\"
    case c if c < ' '   => " "
    case c              => c.toString
  } + "\""

@main def exec(cpgFile: String, lang: String, out: String): Unit = {
  importCpg(cpgFile)

  val variants: List[(String, () => Iterator[io.shiftleft.codepropertygraph.generated.nodes.CfgNode], () => Iterator[io.shiftleft.codepropertygraph.generated.nodes.CfgNode])] =
    if (lang == "jssrc") {
      val sink = () => cpg.call.name("exec|execSync|execFile|execFileSync|spawn|spawnSync").argument
      List(
        ("param-req-to-exec-arg", () => cpg.parameter.name("req"), sink),
        ("req.url-call-to-exec-arg", () => cpg.call.code(".*req\\.url.*"), sink),
        ("url.parse-call-to-exec-arg", () => cpg.call.code(".*url\\.parse.*"), sink)
      )
    } else {
      val sink = () => cpg.call.name("check_output|check_call|run|call|Popen|system").argument
      List(
        ("request.args-call-to-subprocess-arg", () => cpg.call.code(".*request\\.args.*"), sink),
        ("get-on-request-to-subprocess-arg", () => cpg.call.name("get").code(".*request.*"), sink)
      )
    }

  val entries = variants.map { case (name, src, snk) =>
    val sources = src().l
    val sinks = snk().l
    val flows = snk().reachableByFlows(src()).l
    val paths = flows.take(5).map { f =>
      f.elements.map { e =>
        val file = e.file.name.headOption.getOrElse("?")
        file + ":" + e.lineNumber.map(_.toString).getOrElse("?") + ":" + e.code.take(60)
      }
    }
    "{\"variant\":" + esc(name) + ",\"sources\":" + sources.size + ",\"sinks\":" + sinks.size +
      ",\"flows\":" + flows.size + ",\"paths\":[" +
      paths.map(p => "[" + p.map(esc).mkString(",") + "]").mkString(",") + "]}"
  }
  java.nio.file.Files.writeString(java.nio.file.Path.of(out), "[" + entries.mkString(",") + "]")
}
