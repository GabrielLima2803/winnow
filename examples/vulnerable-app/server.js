// ⚠️ APLICAÇÃO PROPOSITALMENTE VULNERÁVEL — usada só como alvo de demonstração
// do Winnow. NUNCA rode isto exposto na rede nem use estes padrões em produção.

const express = require('express');
const { exec } = require('child_process');
const fs = require('fs');
const path = require('path');
const jwt = require('jsonwebtoken');
const _ = require('lodash');
const db = require('./db');

const app = express();
app.use(express.json());

const JWT_SECRET = 'super-secret-key-123'; // segredo fixo no código

// SQL Injection: entrada do usuário concatenada na query
app.get('/users', async (req, res) => {
  const rows = await db.query("SELECT * FROM users WHERE id = '" + req.query.id + "'");
  res.json(rows);
});

// Command Injection: entrada do usuário vai direto para o shell
app.get('/ping', (req, res) => {
  exec('ping -c 1 ' + req.query.host, (err, stdout) => {
    res.send(stdout);
  });
});

// Path Traversal: ?file=../../etc/passwd
app.get('/download', (req, res) => {
  const filePath = path.join(__dirname, 'uploads', req.query.file);
  res.send(fs.readFileSync(filePath, 'utf8'));
});

// Code Injection: eval de entrada do usuário
app.post('/calc', (req, res) => {
  res.json({ result: eval(req.body.expression) });
});

// XSS refletido
app.get('/hello', (req, res) => {
  res.send('<h1>Olá, ' + req.query.name + '</h1>');
});

// Open Redirect
app.get('/go', (req, res) => {
  res.redirect(req.query.next);
});

// JWT: segredo fixo e sem verificação de algoritmo
app.post('/login', (req, res) => {
  const token = jwt.sign({ user: req.body.user, role: 'user' }, JWT_SECRET);
  res.json({ token });
});

app.get('/me', (req, res) => {
  const payload = jwt.decode(req.headers.authorization); // decode NÃO valida assinatura
  res.json(payload);
});

// Prototype pollution via merge profundo com dados do usuário
app.post('/settings', (req, res) => {
  const settings = _.merge({}, req.body);
  res.json(settings);
});

app.listen(3000);
