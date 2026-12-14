const cp = require('child_process'); const crypto = require('crypto');
function run(req, res) {
  eval(req.query.code);
  cp.exec("ls " + req.query.dir, () => {});
  document.getElementById("x").innerHTML = req.query.name;
  crypto.createHash("md5").update("x");
  https.request({ host: "a", rejectUnauthorized: false });
}
