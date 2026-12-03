import * as http from "http";
import * as url from "url";
import { buildJob } from "./jobs";

// PLANTED ISSUE (do not fix): the `target` query parameter reaches
// child_process.exec in shell.ts through buildJob -> runShell, three files apart.
http
  .createServer((req, res) => {
    const query = url.parse(req.url || "", true).query;
    res.end(buildJob(String(query.target)));
  })
  .listen(8080);
