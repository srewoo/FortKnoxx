const { exec } = require("child_process");
const fs = require("fs");
const db = require("./db");

async function byName(name) {
  return db.query("SELECT * FROM users WHERE name = '" + name + "'"); // VULN:CWE-89
}

async function byNameSafe(name) {
  return db.query("SELECT * FROM users WHERE name = ?", [name]);
}

function ping(host) {
  exec("ping -c 1 " + host); // VULN:CWE-78
}

function read(name) {
  return fs.readFileSync("/srv/files/" + name); // VULN:CWE-22
}

async function fetchUrl(url) {
  return fetch(url); // VULN:CWE-918
}

function calculate(expression) {
  return eval(expression); // VULN:CWE-94
}

module.exports = { byName, byNameSafe, ping, read, fetchUrl, calculate };
