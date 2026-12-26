// DELIBERATELY VULNERABLE test data.
const { exec } = require("child_process");
function handler(req, res, db) {
  db.query("SELECT * FROM users WHERE id = " + req.query.id);
  exec(`convert ${req.query.file} out.png`);
  document.getElementById("out").innerHTML = req.query.name;
  eval(req.body.expression);
}
