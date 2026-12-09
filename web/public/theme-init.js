(function () {
  try {
    var stored = localStorage.getItem("ohmynet-theme") || "system";
    var prefersDark =
      window.matchMedia &&
      window.matchMedia("(prefers-color-scheme: dark)").matches;
    var resolved =
      stored === "dark" || (stored === "system" && prefersDark)
        ? "dark"
        : "light";
    var root = document.documentElement;
    root.classList.remove("light", "dark");
    root.classList.add(resolved);
    root.style.colorScheme = resolved;
  } catch {
    // 忽略受限环境下的 localStorage 读取异常
  }
})();
