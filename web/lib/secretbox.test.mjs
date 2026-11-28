// Runs with `node --test web/lib/*.test.mjs` (make web-check). Every admin
// connection string box is hidden by default and has the same eye button;
// secretBox in page.js is the one helper that wires them.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

import { busy, NOT_A_URL, parsesAsPostgresUrl, resetString, secretBox, watchString } from "./page.js";

const node = (type = "text") => {
  const n = { type, disabled: false, attrs: {}, listeners: {}, textContent: "", childNodes: [] };
  n.setAttribute = (k, v) => { n.attrs[k] = String(v); };
  n.getAttribute = (k) => n.attrs[k] ?? null;
  n.addEventListener = (t, f) => { n.listeners[t] = f; };
  return n;
};
const html = (page) => readFileSync(new URL(`../${page}/index.html`, import.meta.url), "utf8");

// Every admin string box: the page, the box's id and its eye's id.
const BOXES = [
  ["setup", "database-url", "admin-reveal"],
  ["setup", "paste-url", "reveal"],
  ["connect", "database-url", "reveal"],
  ["connect", "r-database-url", "r-reveal"],
];

test("the box starts hidden, the eye shows and hides it, and a paste hides it again", () => {
  const input = node("text");
  const eye = node();
  const box = secretBox(input, eye);
  assert.equal(input.type, "password");
  assert.equal(eye.getAttribute("aria-pressed"), "false");
  assert.equal(eye.getAttribute("aria-label"), "Show connection string");
  eye.listeners.click();
  assert.equal(input.type, "text");
  assert.equal(eye.getAttribute("aria-pressed"), "true");
  assert.equal(eye.getAttribute("aria-label"), "Hide connection string");
  eye.listeners.click();
  assert.equal(input.type, "password");
  assert.equal(eye.getAttribute("aria-label"), "Show connection string");
  eye.listeners.click();
  input.listeners.paste();
  assert.equal(input.type, "password");
  assert.equal(eye.getAttribute("aria-pressed"), "false");
  eye.listeners.click();
  box.hide();
  assert.equal(input.type, "password");
  assert.equal(eye.getAttribute("aria-pressed"), "false");
});

test("the eye is locked with the box while an action runs, and a locked eye does nothing", () => {
  const input = node("text");
  const eye = node();
  const button = node();
  const box = secretBox(input, eye);
  assert.deepEqual(box.controls, [input, eye]);
  const done = busy(button, "Checking…", box.controls);
  assert.equal(input.disabled, true);
  assert.equal(eye.disabled, true);
  eye.listeners.click();
  assert.equal(input.type, "password");
  done();
  assert.equal(input.disabled, false);
  assert.equal(eye.disabled, false);
  eye.listeners.click();
  assert.equal(input.type, "text");
});

test("every admin string box is a password box with the same eye button", () => {
  for (const [page, input, eye] of BOXES) {
    const src = html(page);
    const box = src.match(new RegExp(`<input id="${input}"[^>]*>`))?.[0];
    assert.ok(box, `${page}: #${input}`);
    assert.match(box, /type="password"/);
    assert.match(box, /autocomplete="off"/);
    assert.match(box, /autocapitalize="off"/);
    assert.match(box, /spellcheck="false"/);
    const button = src.match(new RegExp(`<button id="${eye}"[^>]*>`))?.[0];
    assert.ok(button, `${page}: #${eye}`);
    assert.match(button, /aria-label="Show connection string"/);
    assert.match(button, /aria-pressed="false"/);
  }
});

test("no password box on a page lacks an eye, and each pair is wired through secretBox", () => {
  for (const page of ["setup", "connect"]) {
    const src = html(page);
    const inputs = [...src.matchAll(/<input id="([^"]+)"[^>]*type="password"/g)].map((m) => m[1]);
    assert.deepEqual(inputs.sort(), BOXES.filter((b) => b[0] === page).map((b) => b[1]).sort());
  }
  const js = ["setup", "connect", "remove"].map((f) => readFileSync(new URL(`./${f}.js`, import.meta.url), "utf8")).join("\n");
  for (const [, input, eye] of BOXES) assert.ok(js.includes(`secretBox($("${input}"), $("${eye}"))`), input);
});

const later = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

// A box with its eye and Check button, as a page wires them.
function watched(delay = 20) {
  const input = node("password");
  input.value = "";
  const eye = node();
  const button = node();
  const box = secretBox(input, eye);
  const sent = [];
  watchString(box, () => { sent.push(input.value); }, { delay, button });
  const type = (v) => { input.value = v; input.listeners.input({ inputType: "insertText" }); };
  const paste = (v) => { input.listeners.paste(); input.value = v; input.listeners.input({ inputType: "insertFromPaste" }); };
  return { input, button, sent, type, paste };
}
const FULL = "postgresql://admin@db.example.com/app";

test("a paste is checked once, after the delay, only when it parses", async () => {
  const w = watched();
  assert.equal(w.button.disabled, true, "Check starts off");
  for (const partial of ["", "p", "postgresql://", "postgresql://postgres", "mysql://u@h/d"]) {
    w.paste(partial);
    await later(40);
    assert.equal(w.sent.length, 0, `"${partial}" sends nothing`);
    assert.equal(w.button.disabled, true, `Check is off for "${partial}"`);
  }
  w.paste(FULL);
  assert.equal(w.button.disabled, false, "Check is on once the string parses");
  await later(10);
  w.paste(FULL + "?sslmode=require");
  await later(10);
  assert.equal(w.sent.length, 0, "not before the delay");
  await later(40);
  assert.deepEqual(w.sent, [FULL + "?sslmode=require"]);
});

test("typing sends nothing, however long the pause; Check sends one", async () => {
  const w = watched();
  w.type("postgresql://admin@db.example.com/ap");
  await later(60);
  w.type(FULL);
  await later(60);
  assert.equal(w.sent.length, 0, "a pause while typing sends nothing");
  w.input.listeners.blur?.();
  assert.equal(w.sent.length, 0, "leaving the box sends nothing");
  w.button.listeners.click();
  assert.deepEqual(w.sent, [FULL]);
  w.type("postgresql://postgres");
  assert.equal(w.button.disabled, true);
  w.button.listeners.click();
  assert.equal(w.sent.length, 1, "a partial string cannot be checked");
});

test("a refused string is not sent again by itself; Check sends it again", async () => {
  const w = watched();
  w.paste(FULL);
  await later(40);
  assert.equal(w.sent.length, 1);
  await later(60);
  w.input.listeners.keydown({ key: "a" });
  assert.equal(w.sent.length, 1, "time and keys send nothing");
  w.button.listeners.click();
  assert.equal(w.sent.length, 2, "Check re-sends");
});

test("what counts as a Postgres connection URL", () => {
  assert.equal(parsesAsPostgresUrl("postgres://u@db.example.com:5432/app?sslmode=require"), true);
  assert.equal(parsesAsPostgresUrl("  postgresql://admin@localhost/app "), true, "a user and no password");
  assert.equal(parsesAsPostgresUrl("postgresql://admin" + ":" + "pw@localhost/app"), true, "a user and a password");
  assert.equal(parsesAsPostgresUrl("postgresql://postgres"), false, "no @ yet");
  assert.equal(parsesAsPostgresUrl("postgresql://user"), false, "no @ yet");
  assert.equal(parsesAsPostgresUrl("postgresql://@localhost/app"), false, "no user");
  assert.equal(parsesAsPostgresUrl("postgresql://localhost/app"), false, "no user");
  assert.equal(parsesAsPostgresUrl("postgres://admin@/app?host=/var/run/postgresql"), true, "the Unix-socket form");
  assert.equal(parsesAsPostgresUrl("postgres://admin@/app"), false, "no host and no host= parameter");
  assert.equal(parsesAsPostgresUrl("postgresql://"), false);
  assert.equal(parsesAsPostgresUrl("postgresql://user@"), false);
  assert.equal(parsesAsPostgresUrl("https://example.com"), false);
  assert.equal(parsesAsPostgresUrl("db.example.com"), false);
});

test("every admin string box has a Check button, off until the string parses and labelled alike", () => {
  const found = [
    ["setup", "check"],
    ["setup", "paste-next"],
    ["connect", "check"],
    ["connect", "r-check"],
  ];
  for (const [page, id] of found) {
    const button = html(page).match(new RegExp(`<button id="${id}"[^>]*>([^<]*)</button>`));
    assert.ok(button, `${page}: #${id}`);
    assert.equal(button[1], "Check");
    assert.match(button[0], /disabled/);
  }
  for (const page of ["setup", "connect"]) assert.doesNotMatch(html(page), /Press Enter/);
});

test("a paste that is no connection URL says so; typing a partial string shows nothing", () => {
  const input = node("password");
  input.value = "";
  const eye = node();
  const button = node();
  const box = secretBox(input, eye);
  const said = [];
  watchString(box, () => {}, { delay: 20, button, notAUrl: (text) => said.push(text) });
  for (const bad of ["host=db user=admin dbname=app", "jdbc:postgresql://db/app", "mysql://u@h/d"]) {
    input.value = bad;
    input.listeners.input({ inputType: "insertFromPaste" });
    assert.equal(said.at(-1), NOT_A_URL, bad);
  }
  input.value = FULL;
  input.listeners.input({ inputType: "insertFromPaste" });
  assert.equal(said.at(-1), "", "a good paste clears the line");
  input.value = "mysql://u@h/d";
  input.listeners.input({ inputType: "insertFromPaste" });
  assert.equal(said.at(-1), NOT_A_URL);
  input.value = "mysql://u@h/";
  input.listeners.input({ inputType: "insertText" });
  assert.equal(said.at(-1), "", "typing clears the line and says nothing new");
  input.value = "postgresql://adm";
  input.listeners.input({ inputType: "insertText" });
  assert.equal(said.at(-1), "", "typing a partial string shows nothing");
  assert.match(NOT_A_URL, /BasaltDB/);
});

test("leaving a paste screen empties the box and hides it again", () => {
  const input = node("text");
  input.value = FULL;
  const eye = node();
  eye.setAttribute("aria-pressed", "true");
  resetString(input, eye);
  assert.equal(input.value, "");
  assert.equal(input.type, "password");
  assert.equal(eye.getAttribute("aria-pressed"), "false");
  assert.equal(eye.getAttribute("aria-label"), "Show connection string");
});
