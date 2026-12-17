// Interaksi ringan untuk Web UI, tanpa library.
(() => {
  const $ = (s, r = document) => r.querySelector(s), $$ = (s, r = document) => [...r.querySelectorAll(s)];

  // Waktu: server mengirim UTC, tampilkan sesuai zona waktu browser
  const rel = new Intl.RelativeTimeFormat("id", { numeric: "auto" });
  $$("time[datetime]").forEach(t => {
    const d = new Date(t.dateTime), s = Math.round((d - Date.now()) / 1000), a = Math.abs(s);
    const full = d.toLocaleString("id-ID", { dateStyle: "medium", timeStyle: "medium" });
    t.title = full;
    t.textContent = t.dataset.full !== undefined ? full
      : a < 60 ? rel.format(s, "second") : a < 3600 ? rel.format(Math.round(s / 60), "minute")
      : a < 86400 ? rel.format(Math.round(s / 3600), "hour") : rel.format(Math.round(s / 86400), "day");
  });

  // Tab, posisi disimpan di hash URL
  $$("[role=tablist]").forEach(list => {
    const tabs = $$("[role=tab]", list);
    const show = (tab, focus) => {
      tabs.forEach(t => {
        const on = t === tab;
        t.setAttribute("aria-selected", on); t.tabIndex = on ? 0 : -1;
        $("#" + t.getAttribute("aria-controls")).hidden = !on;
      });
      if (focus) tab.focus();
    };
    const pick = t => { show(t, true); history.replaceState(null, "", "#" + t.dataset.tab); };
    const fromHash = () => show(tabs.find(t => "#" + t.dataset.tab === location.hash) || tabs[0]);
    tabs.forEach((t, i) => {
      t.onclick = () => pick(t);
      t.onkeydown = e => {
        const n = { ArrowRight: i + 1, ArrowLeft: i - 1, Home: 0, End: tabs.length - 1 }[e.key];
        if (n !== undefined) { e.preventDefault(); pick(tabs[(n + tabs.length) % tabs.length]); }
      };
    });
    addEventListener("hashchange", () => { $$("dialog[open]").forEach(d => d.close()); fromHash(); });
    list.hidden = false; fromHash();
  });

  // Pencarian + filter tabel, atau kartu di halaman depan
  $$("[data-filter]").forEach(box => {
    const rows = $$(`${box.dataset.filter} tbody tr, ${box.dataset.filter} > .tile`), none = $(box.dataset.none);
    const q = $("input", box), sel = $("select", box);
    const run = () => {
      let n = 0;
      rows.forEach(r => {
        const ok = (r.dataset.text || r.textContent).toLowerCase().includes(q.value.trim().toLowerCase())
          && (!sel || !sel.value || r.dataset.tags.split(" ").includes(sel.value));
        r.hidden = !ok; n += ok;
      });
      none.hidden = n > 0;
    };
    q.oninput = run; if (sel) sel.onchange = run; run();
  });

  // Dialog
  document.addEventListener("click", e => {
    const open = e.target.closest("[data-open]");
    if (open) {
      const d = $("#" + open.dataset.open);
      if (open.dataset.container) {
        const ports = open.dataset.ports.split(",").filter(Boolean);
        $("[name=container_name]", d).value = open.dataset.container;
        $("[data-cname]", d).textContent = open.dataset.container;
        $("[name=port]", d).value = ports.length === 1 ? ports[0] : "";
        $("[data-porthint]", d).textContent = ports.length > 1
          ? `Container ini punya beberapa port: ${ports.join(", ")}. Pilih port aplikasi webnya.`
          : ports.length ? "Terdeteksi otomatis dari container."
          : "Container tidak mengumumkan port. Isi port yang didengarkan aplikasinya.";
      }
      d.showModal();
    }
    if (e.target.closest("[data-close]")) e.target.closest("dialog").close();
    const copy = e.target.closest("[data-copy]");
    if (copy) {
      const pre = $("pre", copy.parentElement), done = ok => {
        copy.textContent = ok ? "Tersalin" : "Tekan Ctrl+C"; setTimeout(() => copy.textContent = "Salin", 2000);
      };
      // navigator.clipboard hanya ada di HTTPS/localhost; seleksi manual untuk akses HTTP lewat LAN
      const manual = () => {
        getSelection().selectAllChildren(pre);
        done(document.execCommand("copy"));
      };
      navigator.clipboard ? navigator.clipboard.writeText(pre.textContent).then(() => done(true), manual) : manual();
    }
  });

  // Konfirmasi aksi berisiko + cegah submit ganda
  document.addEventListener("submit", e => {
    const f = e.target;
    if (f.dataset.confirm && !f.dataset.yes) {
      e.preventDefault();
      const d = $("#confirm");
      $("h2", d).textContent = f.dataset.confirm;
      $("p", d).textContent = f.dataset.detail || "";
      const b = $("[data-yes]", d); b.textContent = f.dataset.action;
      b.onclick = () => { f.dataset.yes = 1; d.close(); f.requestSubmit(); };
      d.showModal(); return;
    }
    $$("button:not([type=button])", f).forEach(b => b.disabled = true);
  });
  addEventListener("pageshow", e => { if (e.persisted) $$("button:disabled").forEach(b => b.disabled = false); });

  // Form route: tujuan container ATAU alamat URL
  const kind = $$("[name=target_kind]");
  const sync = () => {
    const v = kind.find(k => k.checked).value;
    $$("[data-kind]").forEach(el => {
      const on = el.dataset.kind === v; el.hidden = !on;
      $$("input,select", el).forEach(i => i.disabled = !on);
    });
    $$("[data-target]").forEach(el => el.hidden = v === "none");  // route DNS node tanpa tujuan
  };
  if (kind.length) { kind.forEach(k => k.onchange = sync); sync(); }

  // Rule yang isinya hanya Host(`a`) || Host(`b`) diedit sebagai daftar hostname biasa. Rule lain tetap apa adanya
  const rule = $("#rule"), hosts = $("#hosts");
  if (rule && hosts) {
    const one = "Host\\(`[A-Za-z0-9._-]+`\\)";
    const simple = open => { $("[data-hosts]").hidden = hosts.disabled = !open; hosts.required = open; $("[data-rule]").hidden = open; };
    hosts.value = [...rule.value.matchAll(/`([^`]+)`/g)].map(x => x[1]).join(", ");
    hosts.oninput = () => rule.value = hosts.value.split(",").map(h => h.trim()).filter(Boolean).map(h => `Host(\`${h}\`)`).join(" || ") || rule.value;
    $("[data-userule]").onclick = () => { simple(false); rule.focus(); };
    simple(new RegExp(`^\\s*${one}(\\s*\\|\\|\\s*${one})*\\s*$`).test(rule.value));
  }

  // Opsi yang hanya berlaku untuk Cloudflare private atau publik. Cukup disembunyikan, nilainya tetap terkirim
  const cf = $$("[name=cf_target]").filter(i => i.form.querySelector("[data-cf]"));
  const syncCf = () => $$("[data-cf]").forEach(el => el.hidden = el.dataset.cf !== cf.find(i => i.checked).value);
  if (cf.length) { cf.forEach(i => i.onchange = syncCf); syncCf(); }

  // Baris isian yang bisa ditambah dan dihapus (daftar akses). Baris terakhir dikosongkan, tidak dibuang
  document.addEventListener("click", e => {
    const add = e.target.closest("[data-addrow]");
    if (add) {
      const t = $("#" + add.dataset.addrow), list = $("#" + add.dataset.addrow.slice(2));
      list.append(t.content.cloneNode(true));
      $("input:not([type=hidden])", list.lastElementChild).focus();
    }
    const del = e.target.closest("[data-delrow]");
    if (del) {
      const row = del.closest(".row");
      if (row.parentElement.children.length > 1) row.remove();
      else $$("input", row).forEach(i => i.value = "");
    }
  });

  // Operator: isian khusus admin tampil tetapi tidak bisa diubah
  $$(".operator form[method=post]:not([data-op])").forEach(f => $$("input,select,textarea", f).forEach(i => i.disabled = true));

  // Halaman depan: tiap alamat dicek dari browser ini. Balasan no-cors tidak bisa dibaca, jadi hanya terjangkau atau tidak
  $$("[data-check]").forEach(async a => {
    const st = $(".st", a), set = (level, text) => { st.className = "st " + level; st.textContent = text; };
    // Browser memblokir permintaan http dari halaman https, jadi hasilnya pasti gagal walau alamatnya hidup
    if (location.protocol === "https:" && a.protocol === "http:") return set("", "Tidak bisa diperiksa");
    set("", "Memeriksa...");
    try {
      await fetch(a.href, { mode: "no-cors", cache: "no-store", credentials: "omit", signal: AbortSignal.timeout(8000) });
      set("ok", "Terjangkau");
    } catch { set("bad", "Tidak terjangkau"); }
  });

  // Halaman bertanda data-refresh dimuat ulang berkala selama tidak sedang dipakai
  const every = +document.body.dataset.refresh;
  if (every) setInterval(() => {
    if (!document.hidden && !$("dialog[open]") && !getSelection().toString()) location.reload();
  }, every * 1000);
})();
