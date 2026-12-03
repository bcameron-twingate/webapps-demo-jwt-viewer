(function () {
  "use strict";

  function setText(id, text) {
    var el = document.getElementById(id);
    if (el) {
      el.textContent = text;
    }
  }

  function fmtLeft(seconds) {
    var s = Math.floor(Math.abs(seconds));
    if (seconds < 0) {
      return "expired " + s + "s ago";
    }
    var h = Math.floor(s / 3600);
    var m = Math.floor((s % 3600) / 60);
    return "expires in " + h + "h " + m + "m " + (s % 60) + "s";
  }

  // Countdown: the offset between server and browser clocks is fixed once per element, so the
  // display does not depend on the browser's clock being right.
  function tick() {
    var els = document.querySelectorAll("[data-countdown]");
    for (var i = 0; i < els.length; i++) {
      var el = els[i];
      var exp = parseFloat(el.dataset.exp);
      var serverNow = parseFloat(el.dataset.serverNow);
      if (isNaN(exp) || isNaN(serverNow)) {
        continue;
      }
      if (!el.dataset.offset) {
        el.dataset.offset = String(serverNow - Date.now() / 1000);
      }
      var now = Date.now() / 1000 + parseFloat(el.dataset.offset);
      el.textContent = fmtLeft(exp - now);
    }
  }

  function flash(text) {
    setText("copy-status", text);
    window.setTimeout(function () {
      setText("copy-status", "");
    }, 2000);
  }

  function fallbackCopy(pre) {
    var range = document.createRange();
    range.selectNodeContents(pre);
    var sel = window.getSelection();
    sel.removeAllRanges();
    sel.addRange(range);
    var ok = false;
    try {
      ok = document.execCommand("copy");
    } catch (e) {
      ok = false;
    }
    flash(ok ? "copied" : "copy failed");
  }

  function copyClaims() {
    var pre = document.getElementById("claims-json");
    if (!pre) {
      return;
    }
    if (navigator.clipboard && window.isSecureContext) {
      navigator.clipboard.writeText(pre.textContent).then(
        function () { flash("copied"); },
        function () { fallbackCopy(pre); }
      );
    } else {
      fallbackCopy(pre);
    }
  }

  document.addEventListener("click", function (ev) {
    if (ev.target instanceof Element && ev.target.id === "copy-claims") {
      copyClaims();
    }
  });

  // htmx does not swap 4xx responses, so say so instead of leaving a stale verdict unexplained.
  document.addEventListener("htmx:responseError", function (ev) {
    var status = ev.detail && ev.detail.xhr ? ev.detail.xhr.status : "error";
    setText("reverify-status", "re-verify returned " + status);
  });
  document.addEventListener("htmx:sendError", function () {
    setText("reverify-status", "re-verify failed: network error");
  });
  document.addEventListener("htmx:afterSwap", tick);

  window.setInterval(tick, 1000);
  tick();
})();
