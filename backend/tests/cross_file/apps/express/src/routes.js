const express = require("express");
const path = require("path");
const service = require("./service");

const router = express.Router();

router.get("/users", async (req, res) => {
  res.json(await service.findUser(req.query.name));
});

router.post("/ping", (req, res) => {
  service.ping(req.body.host);
  res.end();
});

router.get("/files/:name", (req, res) => {
  service.read(path.basename(req.params.name));
  res.send(service.read(req.params.name));
});

router.get("/proxy", async (req, res) => {
  res.send(await service.fetchUrl(req.headers["x-target"]));
});

router.get("/calc", (req, res) => {
  service.calculate(parseInt(req.query.n, 10));
  res.json(service.calculate(req.query.expr));
});

router.get("/safe", async (req, res) => {
  res.json(await service.findUserSafe(req.query.name));
});

module.exports = router;
