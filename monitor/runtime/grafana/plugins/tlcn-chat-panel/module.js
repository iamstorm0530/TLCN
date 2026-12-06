define(["react", "react-dom", "@grafana/data"], function (React, ReactDOM, grafanaData) {
  "use strict";
  var h = React.createElement;
  var BASE = "http://127.0.0.1:8765";
  var surface = { background: "#151e2d", color: "#e8edf6", border: "1px solid #3d526d", borderRadius: 14, boxShadow: "0 18px 44px #0009" };
  var button = { border: 0, borderRadius: 9, padding: "9px 12px", color: "#fff", background: "#397ce7", cursor: "pointer", fontWeight: 650 };

  function formatSummary(s) {
    var recent = s.recent_flagged || [];
    var latest = recent.length ? " Cửa sổ mới nhất: " + recent[0].window_start + " UTC trên " + recent[0].host +
      ", " + recent[0].event_count + " log, mức " + (recent[0].priority === "high" ? "ưu tiên cao" : "cảnh báo") + "." : "";
    return "Trong " + s.hours + " giờ qua, hệ thống nhận " + s.events_received + " log và phân tích " +
      s.windows_analyzed + " cửa sổ. Có " + s.windows_flagged + " cửa sổ được gắn cờ (" +
      s.high_priority + " ưu tiên cao, " + s.warning + " cảnh báo). " + s.reviewed_routine +
      " cửa sổ được người đánh giá là hoạt động thường lệ." + latest +
      " Cờ mô hình là ưu tiên kiểm tra, chưa xác nhận sự cố.";
  }

  function Bubble() {
    var state = React.useState(false), open = state[0], setOpen = state[1];
    var range = React.useState(1), hours = range[0], setHours = range[1];
    var entry = React.useState(""), question = entry[0], setQuestion = entry[1];
    var turns = React.useState([]), history = turns[0], setHistory = turns[1];
    var busyState = React.useState(false), busy = busyState[0], setBusy = busyState[1];
    var errorState = React.useState(""), error = errorState[0], setError = errorState[1];
    var snapState = React.useState(null), snapshot = snapState[0], setSnapshot = snapState[1];
    var csrfState = React.useState(""), csrf = csrfState[0], setCsrf = csrfState[1];
    var endRef = React.useRef(null);

    function fetchSnapshot(selectedHours) {
      return fetch(BASE + "/api/dashboard-snapshot?hours=" + selectedHours, { cache: "no-store" })
        .then(function (response) { if (!response.ok) throw new Error("Không đọc được dữ liệu dashboard (HTTP " + response.status + ")"); return response.json(); })
        .then(function (data) { setSnapshot(data.snapshot); setCsrf(data.csrf); return data; });
    }
    React.useEffect(function () {
      if (open) fetchSnapshot(hours).catch(function (cause) { setError(cause.message); });
    }, [open, hours]);
    React.useEffect(function () { if (endRef.current) endRef.current.scrollIntoView({ block: "nearest" }); }, [history]);

    function summarize() {
      setBusy(true); setError("");
      fetchSnapshot(hours).then(function (data) {
        setHistory(function (old) { return old.concat([{ role: "assistant", content: formatSummary(data.snapshot) }]); });
      }).catch(function (cause) { setError(cause.message); }).finally(function () { setBusy(false); });
    }
    function send() {
      var value = question.trim();
      if (!value || busy) return;
      setQuestion(""); setError(""); setBusy(true);
      var previous = history.slice(-6);
      setHistory(function (old) { return old.concat([{ role: "user", content: value }]); });
      var token = csrf ? Promise.resolve(csrf) : fetchSnapshot(hours).then(function (data) { return data.csrf; });
      token.then(function (key) {
        return fetch(BASE + "/api/dashboard-chat", {
          method: "POST", headers: { "Content-Type": "application/json", "X-TLCN-CSRF": key },
          body: JSON.stringify({ question: value, history: previous, hours: hours })
        });
      }).then(function (response) {
        return response.json().then(function (data) { if (!response.ok) throw new Error(data.error || "Không thể trả lời"); return data; });
      }).then(function (data) {
        setSnapshot(data.snapshot);
        setHistory(function (old) { return old.concat([{ role: "assistant", content: data.answer }]); });
      }).catch(function (cause) { setError(cause.message); }).finally(function () { setBusy(false); });
    }

    var bubble = h("button", {
      type: "button", "aria-label": open ? "Đóng trợ lý" : "Mở trợ lý TLCN", "aria-expanded": open,
      onClick: function () { setOpen(!open); },
      style: Object.assign({}, button, { position: "fixed", right: 82, bottom: 22, zIndex: 2001,
        borderRadius: 999, minWidth: 58, height: 58, boxShadow: "0 8px 22px #000a",
        fontSize: 22, border: "2px solid #9ac2ff" })
    }, open ? "×" : "💬");
    var messages = history.map(function (turn, index) {
      return h("div", { key: index, style: { padding: "9px 11px", margin: "8px 0", borderRadius: 10,
        whiteSpace: "pre-wrap", lineHeight: 1.5, background: turn.role === "user" ? "#204c80" : "#21344d",
        marginLeft: turn.role === "user" ? 35 : 0, marginRight: turn.role === "user" ? 0 : 25 } }, turn.content);
    });
    var panel = open ? h("section", { role: "dialog", "aria-label": "Trợ lý nhật ký bảo mật Linux",
      style: Object.assign({}, surface, { position: "fixed", zIndex: 2000, right: 82, bottom: 90,
        width: "min(440px, calc(100vw - 100px))", height: "min(570px, calc(100vh - 115px))",
        display: "flex", flexDirection: "column", overflow: "hidden", fontFamily: "Arial, sans-serif", fontSize: 14 }) },
      h("div", { style: { display: "flex", alignItems: "center", justifyContent: "space-between", padding: "13px 15px", borderBottom: "1px solid #3d526d" } },
        h("strong", null, "Trợ lý nhật ký bảo mật Linux"),
        h("button", { type: "button", onClick: function () { setOpen(false); }, style: Object.assign({}, button, { padding: "5px 10px", background: "#32435a" }) }, "Đóng")),
      h("div", { style: { padding: "10px 14px", borderBottom: "1px solid #33475e", color: "#a9c2e0" } },
        "Chỉ giải thích log và cảnh báo của đề tài. AI không xác nhận sự cố hoặc sửa nhãn."),
      h("div", { style: { padding: "12px 14px", display: "flex", alignItems: "flex-start", gap: 12 } },
        h("label", { style: { display: "flex", flex: 1, minWidth: 0, flexDirection: "column", gap: 5,
          color: "#c7d8ef", fontSize: 13, fontWeight: 600 } },
          "Chọn thời gian",
          h("select", { value: hours, "aria-label": "Chọn thời gian", onChange: function (event) { setHours(Number(event.target.value)); },
            style: { display: "block", width: "100%", minWidth: 0, height: 43, fontSize: 14,
              background: "#0d1726", color: "#fff", border: "1px solid #6685aa", borderRadius: 9, padding: "8px 12px" } },
            [1, 6, 24].map(function (value) { return h("option", { key: value, value: value }, value + " giờ qua"); }))),
        h("div", { style: { display: "flex", width: 125, flexShrink: 0, flexDirection: "column", alignItems: "center", gap: 5, paddingTop: 19 } },
          h("button", { type: "button", onClick: summarize, disabled: busy,
            style: Object.assign({}, button, { width: "100%", height: 43, whiteSpace: "nowrap" }) }, "Tóm tắt"),
          h("small", { style: { fontSize: 11, color: "#9db0cb", whiteSpace: "nowrap" } },
            snapshot ? snapshot.windows_flagged + " cửa sổ gắn cờ" : ""))),
      h("div", { style: { flex: 1, overflowY: "auto", padding: "2px 12px" }, "aria-live": "polite" },
        messages.length ? messages : h("p", { style: { color: "#b6c8df", lineHeight: 1.5 } }, "Chọn Tóm tắt hoặc hỏi về log, cửa sổ cảnh báo và đánh giá của người dùng."),
        busy ? h("p", { style: { color: "#9abfff" } }, "Đang xử lý…") : null,
        error ? h("p", { role: "alert", style: { color: "#ffb5a8" } }, error) : null,
        h("div", { ref: endRef })),
      h("div", { style: { display: "flex", gap: 6, padding: 11, borderTop: "1px solid #3d526d" } },
        h("input", { value: question, maxLength: 700, placeholder: "Hỏi về tình hình cảnh báo…",
          "aria-label": "Câu hỏi về đề tài", onChange: function (event) { setQuestion(event.target.value); },
          onKeyDown: function (event) { if (event.key === "Enter") send(); },
          style: { minWidth: 0, flex: 1, borderRadius: 8, padding: "9px 10px", background: "#0d1726", color: "#fff", border: "1px solid #4b607a" } }),
        h("button", { type: "button", onClick: send, disabled: busy || !question.trim(), style: button }, "Gửi"))
    ) : null;
    return ReactDOM.createPortal(h(React.Fragment, null, bubble, panel), document.body);
  }

  function OverviewPanel() {
    return h(React.Fragment, null,
      h("div", { style: { padding: "4px 12px", color: "#c4c7d4", fontFamily: "Arial, sans-serif" } },
        h("div", { style: { fontSize: 32, marginBottom: 13 } }, "Linux Security Log Monitoring"),
        h("div", { style: { fontSize: 20, lineHeight: 1.4 } },
          "Track incoming logs and windows flagged by the model. Select a time range above; the dashboard refreshes every 10 seconds.")),
      h(Bubble));
  }

  return { plugin: new grafanaData.PanelPlugin(OverviewPanel) };
});
