// Runs with `node --test web/lib/*.test.mjs` (make web-check). Every admin
// connection string box is hidden by default and has the same eye button;
// secretBox in page.js is the one helper that wires them.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

import { busy, parsesAsPostgresUrl, secretBox, watchString } from "./page.js";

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

test("a box checks by itself once, after its last change, only for a string that parses", async () => {
  const input = node("password");
  input.value = "";
  let checks = 0;
  watchString(input, () => { checks++; }, 20);
  // Typing a partial string: nothing is sent.
  for (const partial of ["", "p", "postgres:/", "postgresql://", "mysql://u@h/d", "postgresql://:pw@/db"]) {
    input.value = partial;
    input.listeners.input();
    await later(40);
    assert.equal(checks, 0, `"${partial}" sends nothing`);
  }
  // A paste that changes the box twice is one check, after the last change.
  input.value = "postgresql://u@db.example.com/app";
  input.listeners.input();
  await later(10);
  input.value = "postgres://u@db.example.com:5432/app";
  input.listeners.input();
  await later(10);
  assert.equal(checks, 0, "not before the delay");
  await later(40);
  assert.equal(checks, 1);
  // A string that stops parsing before the delay drops the check.
  input.value = "postgresql://u@db.example.com/app";
  input.listeners.input();
  input.value = "";
  input.listeners.input();
  await later(40);
  assert.equal(checks, 1);
});

test("what counts as a Postgres connection URL", () => {
  assert.equal(parsesAsPostgresUrl("postgres://u@db.example.com:5432/app?sslmode=require"), true);
  assert.equal(parsesAsPostgresUrl("  postgresql://localhost/app "), true);
  assert.equal(parsesAsPostgresUrl("postgresql://"), false);
  assert.equal(parsesAsPostgresUrl("postgresql://user@"), false);
  assert.equal(parsesAsPostgresUrl("https://example.com"), false);
  assert.equal(parsesAsPostgresUrl("db.example.com"), false);
});

test("no page has a Check or Continue button for the string", () => {
  const setup = html("setup");
  const connect = html("connect");
  assert.doesNotMatch(setup, /<button id="check"/);
  assert.doesNotMatch(setup, /<button id="paste-next"/);
  assert.doesNotMatch(connect, /<button id="check"/);
  assert.doesNotMatch(connect, /<button id="r-check"/);
});
