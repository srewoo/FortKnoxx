const repo = require("./repo");

async function findUser(name) {
  return repo.byName(name);
}

async function findUserSafe(name) {
  return repo.byNameSafe(name);
}

function ping(host) {
  repo.ping(host);
}

function read(name) {
  return repo.read(name);
}

async function fetchUrl(url) {
  return repo.fetchUrl(url);
}

function calculate(expression) {
  return repo.calculate(expression);
}

module.exports = { findUser, findUserSafe, ping, read, fetchUrl, calculate };
