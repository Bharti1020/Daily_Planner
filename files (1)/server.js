// Daily Planner backend: Express + JSON file storage + JWT auth
const express = require("express");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const SECRET = process.env.JWT_SECRET || "change-this-secret";
const DB_FILE = path.join(__dirname, "db.json");
const STATUSES = ["Not started", "Working on it", "Stuck", "Done"];

const load = () => (fs.existsSync(DB_FILE) ? JSON.parse(fs.readFileSync(DB_FILE)) : { users: [], lists: [] });
const save = (db) => fs.writeFileSync(DB_FILE, JSON.stringify(db, null, 2));
const id = () => crypto.randomUUID();

const app = express();
app.use(express.json());
app.use(express.static(path.join(__dirname, "public")));

// ---------- auth ----------
function auth(req, res, next) {
  const token = (req.headers.authorization || "").replace("Bearer ", "");
  try { req.user = jwt.verify(token, SECRET); next(); }
  catch { res.status(401).json({ error: "Please log in again." }); }
}
const sign = (u) => jwt.sign({ id: u.id, name: u.name }, SECRET, { expiresIn: "7d" });

app.post("/api/register", (req, res) => {
  const { name, email, password } = req.body;
  if (!name || !email || !password || password.length < 6)
    return res.status(400).json({ error: "Enter name, email and a password of 6+ characters." });
  const db = load();
  if (db.users.some((u) => u.email === email.toLowerCase()))
    return res.status(409).json({ error: "This email is already registered." });
  const user = { id: id(), name, email: email.toLowerCase(), hash: bcrypt.hashSync(password, 10) };
  db.users.push(user); save(db);
  res.json({ token: sign(user), name: user.name });
});

app.post("/api/login", (req, res) => {
  const { email = "", password = "" } = req.body;
  const user = load().users.find((u) => u.email === email.toLowerCase());
  if (!user || !bcrypt.compareSync(password, user.hash))
    return res.status(401).json({ error: "Email or password is incorrect." });
  res.json({ token: sign(user), name: user.name });
});

// ---------- validation ----------
function validateTask(t) {
  if (!t.name || !t.name.trim()) return "Task name is required.";
  if (!t.dueDate || !t.startDate || !t.endDate) return "Due date and the start/end dates are required.";
  if (t.startDate > t.endDate) return "Timeline end date cannot be before the start date.";
  if (t.dueDate < t.startDate || t.dueDate > t.endDate) return "Due date must fall inside the timeline.";
  return null;
}
const clean = (t) => ({
  name: t.name.trim(), dueDate: t.dueDate, startDate: t.startDate, endDate: t.endDate,
});

// ---------- lists (a "new task" group holding many daily tasks) ----------
app.get("/api/lists", auth, (req, res) =>
  res.json(load().lists.filter((l) => l.userId === req.user.id)));

app.post("/api/lists", auth, (req, res) => {
  if (!req.body.title?.trim()) return res.status(400).json({ error: "Give the list a title." });
  const db = load();
  const list = { id: id(), userId: req.user.id, title: req.body.title.trim(), tasks: [] };
  db.lists.push(list); save(db); res.json(list);
});

app.delete("/api/lists/:id", auth, (req, res) => {
  const db = load();
  db.lists = db.lists.filter((l) => !(l.id === req.params.id && l.userId === req.user.id));
  save(db); res.json({ ok: true });
});

// ---------- tasks inside a list ----------
const findList = (db, req) => db.lists.find((l) => l.id === req.params.id && l.userId === req.user.id);

app.post("/api/lists/:id/tasks", auth, (req, res) => {
  const err = validateTask(req.body);
  if (err) return res.status(400).json({ error: err });
  const db = load(), list = findList(db, req);
  if (!list) return res.status(404).json({ error: "List not found." });
  const task = { id: id(), ...clean(req.body), status: "Not started", message: "" };
  list.tasks.push(task); save(db); res.json(task);
});

app.put("/api/lists/:id/tasks/:taskId", auth, (req, res) => {
  const err = validateTask(req.body);
  if (err) return res.status(400).json({ error: err });
  const db = load(), list = findList(db, req);
  const i = list?.tasks.findIndex((t) => t.id === req.params.taskId);
  if (!list || i < 0) return res.status(404).json({ error: "Task not found." });
  list.tasks[i] = { ...list.tasks[i], ...clean(req.body) };
  save(db); res.json(list.tasks[i]);
});

// change status and/or message after the task is created
app.patch("/api/lists/:id/tasks/:taskId", auth, (req, res) => {
  const db = load(), list = findList(db, req);
  const task = list?.tasks.find((t) => t.id === req.params.taskId);
  if (!task) return res.status(404).json({ error: "Task not found." });
  if (req.body.status !== undefined) {
    if (!STATUSES.includes(req.body.status)) return res.status(400).json({ error: "Invalid status." });
    task.status = req.body.status;
  }
  if (req.body.message !== undefined) task.message = String(req.body.message).trim().slice(0, 500);
  save(db); res.json(task);
});

app.delete("/api/lists/:id/tasks/:taskId", auth, (req, res) => {
  const db = load(), list = findList(db, req);
  if (!list) return res.status(404).json({ error: "List not found." });
  list.tasks = list.tasks.filter((t) => t.id !== req.params.taskId);
  save(db); res.json({ ok: true });
});

app.listen(process.env.PORT || 3000, () => console.log("Running on http://localhost:3000"));