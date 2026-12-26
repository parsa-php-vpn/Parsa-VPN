:root {
  --bg: #0b0d17;
  --bg-soft: #10132370;
  --surface: #141728;
  --surface-2: #191d33;
  --border: #262b47;
  --border-soft: #1e2238;
  --text: #eef0fb;
  --text-dim: #9497b8;
  --text-faint: #6c6f8f;
  --accent-1: #8b7bf7;
  --accent-2: #4fc3f7;
  --accent-grad: linear-gradient(120deg, var(--accent-1), var(--accent-2));
  --good: #4ade80;
  --good-bg: #123322;
  --good-border: #235a3e;
  --bad: #fb7185;
  --bad-bg: #2c1620;
  --bad-border: #7a2e3d;
  --radius: 14px;
  --radius-sm: 9px;
  --shadow: 0 8px 28px -8px rgba(0, 0, 0, 0.55);
  --mono: "SF Mono", "Cascadia Code", Consolas, monospace;
}

* { box-sizing: border-box; }
html { color-scheme: dark; }
body {
  font-family: -apple-system, "Segoe UI", Roboto, Vazirmatn, Tahoma, sans-serif;
  background: radial-gradient(circle at top left, #171b30 0%, var(--bg) 55%);
  color: var(--text);
  margin: 0;
  -webkit-font-smoothing: antialiased;
}
a { color: inherit; text-decoration: none; }
code {
  background: #0a0c16; padding: 2px 7px; border-radius: 6px; font-size: 12px;
  color: #b3c2ff; font-family: var(--mono); word-break: break-all;
}
pre.log-box {
  background: #0a0c16; padding: 14px; border-radius: var(--radius-sm); font-size: 12px;
  overflow-x: auto; color: var(--text-dim); font-family: var(--mono); line-height: 1.6;
  border: 1px solid var(--border-soft); max-width: 100%;
}
::selection { background: #4a3f9a; }
::-webkit-scrollbar { height: 8px; width: 8px; }
::-webkit-scrollbar-thumb { background: #2a2f4a; border-radius: 8px; }
::-webkit-scrollbar-track { background: transparent; }

/* ===== Setup / Login ===== */
.setup-wrap { min-height: 100vh; display: flex; align-items: center; justify-content: center; padding: 24px; }
.setup-card {
  background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius);
  padding: 32px; max-width: 460px; width: 100%; box-shadow: var(--shadow);
  animation: nrv-rise 0.35s ease;
}
.setup-card h1 {
  text-align: center; font-size: 21px; margin: 0 0 4px; font-weight: 700;
  background: var(--accent-grad); -webkit-background-clip: text; background-clip: text; color: transparent;
}
.setup-card .subtitle { text-align: center; color: var(--text-dim); font-size: 13px; margin-bottom: 24px; }
.setup-card h2 { font-size: 15px; color: var(--text); margin: 0 0 16px; font-weight: 600; }

label { display: block; font-size: 12.5px; color: var(--text-dim); margin: 14px 0 6px; font-weight: 500; }
label:first-child { margin-top: 0; }
input[type=text], input[type=password] {
  width: 100%; padding: 11px 13px; border-radius: var(--radius-sm); border: 1px solid var(--border);
  background: #0c0e1a; color: var(--text); font-size: 13.5px; font-family: inherit;
  transition: border-color 0.15s, box-shadow 0.15s;
}
input[type=text]:focus, input[type=password]:focus {
  outline: none; border-color: var(--accent-1); box-shadow: 0 0 0 3px rgba(139, 123, 247, 0.18);
}
input[type=checkbox] { accent-color: var(--accent-1); width: 16px; height: 16px; cursor: pointer; }
hr { border: none; border-top: 1px solid var(--border); margin: 20px 0; }

/* ===== Buttons ===== */
.btn {
  margin-top: 20px; width: 100%; padding: 12px; border: none; border-radius: var(--radius-sm);
  background: var(--accent-grad); color: #10121e; font-weight: 700;
  font-size: 14px; cursor: pointer; transition: transform 0.12s, opacity 0.12s, box-shadow 0.12s;
  font-family: inherit;
}
.btn:hover { opacity: 0.92; box-shadow: 0 4px 18px -4px rgba(139, 123, 247, 0.45); }
.btn:active { transform: scale(0.98); }
.btn:disabled { opacity: 0.35; cursor: not-allowed; box-shadow: none; transform: none; }
.btn.small { width: auto; margin-top: 0; padding: 7px 15px; font-size: 12.5px; border-radius: 8px; }
.btn.danger { background: linear-gradient(120deg, #fb7185, #ef4444); }
.btn.ghost {
  background: transparent; border: 1px solid var(--border); color: var(--text-dim);
}
.btn.ghost:hover { border-color: var(--accent-1); color: var(--text); box-shadow: none; }

/* ===== Alerts ===== */
.alert {
  padding: 13px 16px; border-radius: var(--radius-sm); font-size: 13px; margin-bottom: 14px;
  line-height: 1.55; border: 1px solid transparent;
}
.alert.bad { background: var(--bad-bg); border-color: var(--bad-border); color: #fca5a5; }
.alert.good { background: var(--good-bg); border-color: var(--good-border); color: #86efac; }

/* ===== Env test rows ===== */
.test-list .row {
  display: flex; justify-content: space-between; align-items: flex-start; gap: 12px;
  padding: 10px 0; border-bottom: 1px dashed var(--border-soft); font-size: 13px;
}
.test-list .row:last-child { border-bottom: none; }
.test-list .row .name { flex: 1; font-weight: 500; }
.test-list .row .detail { font-size: 11.5px; color: var(--text-faint); margin-top: 3px; font-weight: 400; }
.badge {
  font-size: 11px; padding: 4px 11px; border-radius: 20px; white-space: nowrap; font-weight: 600;
  letter-spacing: 0.2px;
}
.badge.ok { background: var(--good-bg); color: var(--good); }
.badge.fail { background: var(--bad-bg); color: var(--bad); }

/* ===== App shell ===== */
.app { display: flex; min-height: 100vh; }
.sidebar {
  width: 220px; background: var(--surface); border-left: 1px solid var(--border);
  padding: 22px 0; flex-shrink: 0; display: flex; flex-direction: column;
}
.sidebar .brand {
  font-weight: 700; font-size: 17px; padding: 0 22px 12px; letter-spacing: 0.2px;
  background: var(--accent-grad); -webkit-background-clip: text; background-clip: text; color: transparent;
  display: flex; align-items: center; gap: 8px;
}
.sidebar .version-row { padding: 0 22px 22px; display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.version-tag { font-size: 11px; color: var(--text-faint); font-weight: 500; }
.update-badge {
  font-size: 10.5px; font-weight: 700; color: #fff; background: linear-gradient(120deg, #ef4444, #f87171);
  padding: 3px 9px; border-radius: 20px; letter-spacing: 0.2px; box-shadow: 0 2px 10px -2px rgba(239, 68, 68, 0.55);
  transition: opacity 0.12s;
}
.update-badge:hover { opacity: 0.88; }
.sidebar nav { display: flex; flex-direction: column; gap: 2px; }
.sidebar nav a {
  display: flex; align-items: center; gap: 10px; padding: 11px 22px; font-size: 13.5px;
  color: var(--text-dim); border-right: 3px solid transparent; font-weight: 500;
  transition: background 0.12s, color 0.12s;
}
.sidebar nav a:hover { color: var(--text); background: var(--surface-2); }
.sidebar nav a.active { color: var(--text); border-right-color: var(--accent-1); background: var(--surface-2); }
.sidebar nav a.logout { margin-top: auto; color: var(--bad); }
.sidebar .icon { width: 16px; text-align: center; opacity: 0.85; font-size: 13px; }
.sidebar nav form.logout-form { margin-top: auto; }
.sidebar nav form.logout-form button.logout,
.mobile-topbar nav form.logout-form button.logout {
  background: none; border: none; cursor: pointer; font: inherit; text-align: inherit;
  width: 100%; padding: 11px 22px; display: flex; align-items: center; gap: 10px;
  color: var(--bad);
}
.mobile-topbar nav form.logout-form { display: inline; }
.mobile-topbar nav form.logout-form button.logout { width: auto; padding: 0; }

.content { flex: 1; padding: 30px 34px; max-width: 960px; width: 100%; margin: 0 auto; }
.content h1 { font-size: 23px; margin: 0 0 22px; font-weight: 700; letter-spacing: -0.2px; }

/* mobile top bar, hidden on desktop */
.mobile-topbar { display: none; }

/* ===== Dashboard stat tiles ===== */
.stat-grid { display: grid; grid-template-columns: repeat(3, 1fr); gap: 14px; margin-bottom: 24px; }
.stat-card {
  background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius);
  padding: 18px; transition: border-color 0.15s;
}
.stat-card:hover { border-color: #33396030; }
.stat-label { font-size: 12px; color: var(--text-dim); font-weight: 500; }
.stat-value { font-size: 25px; font-weight: 700; margin: 8px 0; letter-spacing: -0.3px; }
.stat-bar { height: 6px; background: #0c0e1a; border-radius: 4px; overflow: hidden; }
.stat-bar-fill { height: 100%; background: var(--accent-grad); border-radius: 4px; transition: width 0.4s ease; }

/* ===== Panel boxes ===== */
.panel-box {
  background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius);
  padding: 20px 22px; margin-bottom: 18px; animation: nrv-rise 0.3s ease;
}
.panel-box h2 {
  font-size: 14.5px; color: var(--text); margin: 0 0 15px; padding-bottom: 10px;
  border-bottom: 1px solid var(--border); font-weight: 600; display: flex; align-items: center; gap: 8px;
}
.muted { color: var(--text-faint); font-size: 13px; line-height: 1.65; }

/* ===== Tables ===== */
.table-wrap { overflow-x: auto; margin: 0 -2px; }
.table { width: 100%; border-collapse: collapse; font-size: 13px; min-width: 480px; }
.table th {
  text-align: right; color: var(--text-dim); font-weight: 500; font-size: 12px;
  padding: 9px 8px; border-bottom: 1px solid var(--border);
}
.table td { padding: 11px 8px; border-bottom: 1px dashed var(--border-soft); vertical-align: middle; }
.table tr:last-child td { border-bottom: none; }
.table .actions { display: flex; gap: 6px; flex-wrap: wrap; }

/* ===== Modal ===== */
.modal {
  position: fixed; inset: 0; background: rgba(6, 7, 14, 0.72); display: flex;
  align-items: center; justify-content: center; padding: 18px; z-index: 50;
  backdrop-filter: blur(3px); animation: nrv-fade 0.15s ease;
}
.modal.hidden { display: none; }
.modal-box {
  background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius);
  padding: 22px; max-width: 540px; width: 100%; max-height: 88vh; overflow-y: auto;
  box-shadow: var(--shadow); animation: nrv-rise 0.2s ease;
}
.modal-box h2 { margin-top: 0; font-size: 16px; font-weight: 600; }
.modal-box textarea {
  width: 100%; background: #0a0c16; color: #b3c2ff; border: 1px solid var(--border);
  border-radius: var(--radius-sm); font-size: 11.5px; padding: 10px; margin-bottom: 10px;
  font-family: var(--mono); resize: vertical;
}
.modal-actions { display: flex; gap: 8px; justify-content: flex-end; margin-top: 6px; }

/* ===== Misc ===== */
.field-row { display: flex; align-items: center; gap: 10px; }
.divider-label {
  font-size: 11px; color: var(--text-faint); text-transform: uppercase; letter-spacing: 0.6px;
  margin: 18px 0 8px; font-weight: 600;
}

@keyframes nrv-rise { from { opacity: 0; transform: translateY(6px); } to { opacity: 1; transform: translateY(0); } }
@keyframes nrv-fade { from { opacity: 0; } to { opacity: 1; } }

/* ===== Responsive ===== */
@media (max-width: 860px) {
  .content { padding: 20px; max-width: 100%; }
  .stat-grid { grid-template-columns: repeat(3, 1fr); gap: 10px; }
  .stat-card { padding: 13px; }
  .stat-value { font-size: 20px; }
}

@media (max-width: 680px) {
  .app { flex-direction: column; }
  .sidebar { display: none; }
  .mobile-topbar {
    display: flex; align-items: center; justify-content: space-between;
    background: var(--surface); border-bottom: 1px solid var(--border);
    padding: 14px 18px; position: sticky; top: 0; z-index: 40;
  }
  .mobile-topbar .brand {
    font-weight: 700; font-size: 15px;
    background: var(--accent-grad); -webkit-background-clip: text; background-clip: text; color: transparent;
  }
  .mobile-topbar nav { display: flex; gap: 14px; font-size: 12.5px; }
  .mobile-topbar nav a { color: var(--text-dim); font-weight: 500; }
  .mobile-topbar nav a.active { color: var(--text); }
  .mobile-topbar nav a.logout { color: var(--bad); }
  .content { padding: 18px 16px; }
  .stat-grid { grid-template-columns: 1fr 1fr; }
  .stat-grid .stat-card:last-child { grid-column: 1 / -1; }
  .panel-box { padding: 16px; }
  .table .actions { flex-direction: column; align-items: stretch; }
  .table .actions .btn.small { width: 100%; text-align: center; }
  .setup-card { padding: 22px; }
}

@media (max-width: 420px) {
  .stat-grid { grid-template-columns: 1fr; }
  .stat-grid .stat-card:last-child { grid-column: auto; }
}

/* ===== Parsa VPN theme overrides: RTL glassmorphism ===== */
:root{
  --bg:#05070f; --surface:rgba(255,255,255,.045); --surface-2:rgba(255,255,255,.07);
  --border:rgba(255,255,255,.10); --border-soft:rgba(255,255,255,.07);
  --text-dim:#b9bce0; --text-faint:#8a8db3;
  --accent-1:#8b5cf6; --accent-2:#06b6d4;
  --radius:22px; --radius-sm:12px; --warn:#fbbf24;
}
body{font-family:Vazirmatn,Tahoma,-apple-system,"Segoe UI",sans-serif;background:var(--bg);min-height:100vh}
.orb{position:fixed;border-radius:50%;filter:blur(90px);opacity:.5;z-index:0;pointer-events:none;animation:float 14s ease-in-out infinite}
.orb-1{width:420px;height:420px;background:#8b5cf6;top:-140px;inset-inline-start:-120px}
.orb-2{width:380px;height:380px;background:#06b6d4;bottom:-160px;inset-inline-end:-100px;animation-delay:-7s}
@keyframes float{0%,100%{transform:translateY(0)}50%{transform:translateY(36px)}}
@keyframes fadeUp{from{opacity:0;transform:translateY(14px)}to{opacity:1;transform:translateY(0)}}
.setup-card,.panel-box,.stat-card{background:var(--surface);border:1px solid var(--border);border-radius:var(--radius);backdrop-filter:blur(18px);-webkit-backdrop-filter:blur(18px);animation:fadeUp .5s ease both}
.setup-wrap{position:relative;z-index:1}
.setup-card{max-width:460px;padding:34px}
.setup-card.portal-card{max-width:520px}
.setup-card h1{font-size:24px;font-weight:800}
.logo-badge{width:58px;height:58px;margin:0 auto 14px;border-radius:18px;background:var(--accent-grad);display:flex;align-items:center;justify-content:center;font-size:28px;color:#fff;box-shadow:0 12px 32px -10px rgba(139,92,246,.65)}
.btn{color:#fff}
input[type=number],input[type=date],textarea,select{width:100%;padding:11px 13px;border-radius:var(--radius-sm);border:1px solid var(--border);background:rgba(0,0,0,.35);color:var(--text);font-size:13.5px;font-family:inherit}
input:focus,textarea:focus,select:focus{outline:none;border-color:var(--accent-1);box-shadow:0 0 0 3px rgba(139,92,246,.22)}
.pass-wrap{position:relative}
.pass-wrap .eye{position:absolute;inset-inline-end:8px;top:50%;transform:translateY(-50%);background:none;border:none;color:var(--text-faint);cursor:pointer;font-size:16px;padding:4px}
.badge.warn{background:rgba(251,191,36,.14);color:var(--warn)}
.status-pill{display:inline-flex;align-items:center;gap:6px}
.status-pill::before{content:'';width:7px;height:7px;border-radius:50%;background:currentColor}
.badge.ok.status-pill::before{animation:blink 1.6s ease-in-out infinite}
@keyframes blink{0%,100%{opacity:1}50%{opacity:.25}}
.app{position:relative;z-index:1}
.sidebar{background:rgba(255,255,255,.03);border-inline-end:1px solid var(--border-soft);border-left:none;backdrop-filter:blur(18px);width:230px}
.sidebar .brand{font-size:19px;font-weight:800}
.sidebar nav a{border-right:none;border-inline-start:3px solid transparent}
.sidebar nav a.active{border-right-color:transparent;border-inline-start-color:var(--accent-1)}
.sidebar nav form.logout-form button.logout{text-align:start}
.content{max-width:1020px}
.content h1{font-weight:800}
.stat-grid{grid-template-columns:repeat(4,1fr)}
.stat-grid.sys{grid-template-columns:repeat(3,1fr)}
.stat-card:nth-child(2){animation-delay:.06s}.stat-card:nth-child(3){animation-delay:.12s}.stat-card:nth-child(4){animation-delay:.18s}
.stat-value{font-weight:800}
.panel-box.gradient-border{border:1px solid transparent;background:linear-gradient(rgba(16,18,36,.92),rgba(16,18,36,.92)) padding-box,var(--accent-grad) border-box}
.form-grid{display:grid;grid-template-columns:repeat(3,1fr);gap:14px;align-items:end}
.form-grid .btn{margin-top:0}
.search-box{margin-bottom:14px}
.table th{text-align:start}
.user-cell{display:flex;align-items:center;gap:10px}
.avatar{width:36px;height:36px;border-radius:12px;background:var(--accent-grad);color:#fff;font-weight:800;display:flex;align-items:center;justify-content:center;flex-shrink:0}
.avatar.big{width:58px;height:58px;border-radius:18px;font-size:24px}
.usage-bar{height:7px;background:rgba(0,0,0,.45);border-radius:4px;overflow:hidden;min-width:90px;margin-top:5px}
.usage-fill{height:100%;background:var(--accent-grad);border-radius:4px;transition:width .4s ease}
.usage-fill.danger{background:linear-gradient(120deg,#f59e0b,#ef4444)}
.usage-text{font-size:11.5px;color:var(--text-dim);white-space:nowrap}
.info-grid{display:grid;grid-template-columns:1fr 1fr;gap:12px;margin:16px 0}
.info-box{background:rgba(0,0,0,.3);border:1px solid var(--border-soft);border-radius:16px;padding:14px;text-align:center}
.info-label{font-size:11.5px;color:var(--text-faint);margin-bottom:6px}
.info-value{font-size:16px;font-weight:800;word-break:break-all}
.sub-box{margin-top:16px}
.sub-box textarea{width:100%;background:rgba(0,0,0,.45);color:#b3c2ff;border:1px solid var(--border-soft);border-radius:var(--radius-sm);font-size:11.5px;padding:10px;margin-bottom:10px;font-family:var(--mono);resize:vertical}
.copy-row{display:flex;gap:8px;align-items:stretch}
.copy-row input{flex:1;direction:ltr;text-align:left;font-family:var(--mono);font-size:11.5px}
.copy-row .btn{margin-top:0;width:auto}
.modal-box{background:#101224;border-radius:var(--radius);max-width:560px;animation:fadeUp .3s ease both}
.user-head{display:flex;align-items:center;gap:16px;margin-bottom:18px;flex-wrap:wrap}
.user-head h1{margin:0}
code{direction:ltr;unicode-bidi:embed}
pre.log-box{direction:ltr;text-align:left}
@media (max-width:860px){.stat-grid{grid-template-columns:repeat(2,1fr)}.form-grid{grid-template-columns:1fr}}
@media (max-width:680px){.mobile-topbar{background:rgba(10,12,26,.85);backdrop-filter:blur(16px)}}
@media (max-width:480px){.stat-grid,.stat-grid.sys{grid-template-columns:1fr 1fr}.info-grid{grid-template-columns:1fr}}
