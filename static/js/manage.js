/* Project and administration pages: forms and buttons call the JSON API (same origin, JSON body).
 *
 *   <form data-api="POST /api/projects" [data-redirect="/projects/{id}"]>  fields → JSON object
 *     name="fields.username"   nested keys          data-type="int"   numbers
 *     data-type="list"         comma/line separated data-type="bool"  checkboxes
 *   <button data-api="DELETE /api/…" [data-json='{"…"}'] [data-confirm="…"]>
 *
 * On success the page reloads (or follows data-redirect, with {id} from the response); errors are shown in
 * #manageAlert. Nothing is stored in the browser.
 */
(function () {
  "use strict";
  const alertBox = document.getElementById("manageAlert");

  function show(msg, ok) {
    if (!alertBox) { return; }
    alertBox.className = "alert " + (ok ? "alert-success" : "alert-danger");
    alertBox.textContent = msg;
    alertBox.hidden = false;
    alertBox.scrollIntoView({ block: "nearest" });
  }

  function setPath(obj, path, value) {
    const parts = path.split(".");
    let cur = obj;
    for (let i = 0; i < parts.length - 1; i++) { cur = cur[parts[i]] = cur[parts[i]] || {}; }
    cur[parts[parts.length - 1]] = value;
  }

  function formJson(form) {
    const out = {};
    form.querySelectorAll("input[name], select[name], textarea[name]").forEach(function (el) {
      if (el.disabled || el.dataset.skip !== undefined) { return; }
      const type = el.dataset.type || "";
      let v;
      if (type === "bool") { v = el.checked; }
      else if (el.type === "radio" && !el.checked) { return; }
      else {
        v = el.value;
        if (v === "" && el.dataset.optional !== undefined) { return; }
        if (type === "int") { v = v === "" ? null : Number(v); }
        if (type === "list") { v = v.split(/[\n,]+/).map(function (x) { return x.trim(); }).filter(Boolean); }
        if (type === "intlist") { v = v.split(/[\n,]+/).map(function (x) { return x.trim(); }).filter(Boolean).map(Number); }
      }
      setPath(out, el.name, v);
    });
    return out;
  }

  async function call(spec, body, redirect) {
    const sp = spec.indexOf(" ");
    const method = spec.slice(0, sp), url = spec.slice(sp + 1);
    const opts = { method: method, headers: { "Accept": "application/json" }, credentials: "same-origin" };
    if (body !== undefined) { opts.headers["Content-Type"] = "application/json"; opts.body = JSON.stringify(body); }
    let res, data = {};
    try {
      res = await fetch(url, opts);
      data = await res.json().catch(function () { return {}; });
    } catch (e) {
      show("The server could not be reached. Try again.", false);
      return;
    }
    if (!res.ok || data.ok === false) {
      show(data.error || ("Request failed (HTTP " + res.status + ")."), false);
      return;
    }
    if (data.notice) {                    // e.g. a one-time invitation link: keep it on screen, do not reload
      show(data.notice, true);
      return;
    }
    if (redirect) {
      const obj = data.project || data.credential || data.environment || data.target || data.member || {};
      window.location.assign(redirect.replace("{id}", encodeURIComponent(obj.id || "")));
    } else {
      window.location.reload();
    }
  }

  document.querySelectorAll("form[data-api]").forEach(function (form) {
    form.addEventListener("submit", function (ev) {
      ev.preventDefault();
      if (form.dataset.confirm && !window.confirm(form.dataset.confirm)) { return; }
      call(form.dataset.api, formJson(form), form.dataset.redirect);
    });
  });
  document.querySelectorAll("button[data-api]").forEach(function (btn) {
    btn.addEventListener("click", function () {
      if (btn.dataset.confirm && !window.confirm(btn.dataset.confirm)) { return; }
      let body;
      if (btn.dataset.json) { body = JSON.parse(btn.dataset.json); }
      if (btn.dataset.source) {
        const src = document.getElementById(btn.dataset.source);
        if (src) { body = Object.assign(body || {}, formJson(src)); }
      }
      call(btn.dataset.api, body, btn.dataset.redirect);
    });
  });

  // credential kind → show only that kind's fields
  document.querySelectorAll("select[data-kind-switch]").forEach(function (sel) {
    const form = sel.closest("form");
    function sync() {
      form.querySelectorAll("[data-kind]").forEach(function (box) {
        const on = box.dataset.kind === sel.value;
        box.hidden = !on;
        box.querySelectorAll("input").forEach(function (i) { i.disabled = !on; });
      });
    }
    sel.addEventListener("change", sync);
    sync();
  });
})();
