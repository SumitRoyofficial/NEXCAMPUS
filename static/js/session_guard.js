(function () {
    const meta = document.querySelector('meta[name="csrf-token"]');
    const csrf = meta ? meta.getAttribute("content") : "";
    let isInternalNav = false;

    document.addEventListener("click", function (e) {
        const link = e.target.closest("a");
        if (link && link.getAttribute("href") && !link.getAttribute("href").startsWith("#")) {
            isInternalNav = true;
        }
    });

    document.addEventListener("submit", function () {
        isInternalNav = true;
    });

    function sendHeartbeat() {
        const fd = new FormData();
        fd.append("csrf_token", csrf);
        fetch("/api/heartbeat", { method: "POST", body: fd }).catch(() => {});
    }

    sendHeartbeat();
    setInterval(sendHeartbeat, 10000);

    window.addEventListener("pagehide", function () {
        if (!isInternalNav) {
            const fd = new FormData();
            fd.append("csrf_token", csrf);
            navigator.sendBeacon("/api/tab-closing", fd);
        }
    });
})();
