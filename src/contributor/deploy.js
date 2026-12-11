for (const button of document.querySelectorAll(".copy-btn")) {
  button.addEventListener("click", async () => {
    const code = button.closest(".code-block")?.querySelector("pre code");
    if (!code) return;
    const original = button.textContent;
    try {
      await navigator.clipboard.writeText(code.textContent);
      button.textContent = "已复制";
    } catch {
      button.textContent = "复制失败";
    }
    setTimeout(() => { button.textContent = original; }, 1600);
  });
}
