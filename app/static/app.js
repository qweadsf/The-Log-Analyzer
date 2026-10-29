document.addEventListener("DOMContentLoaded", () => {
  const bars = Array.from(document.querySelectorAll("[data-chart-count]"));
  const maximum = Math.max(1, ...bars.map((bar) => Number(bar.dataset.chartCount) || 0));
  bars.forEach((bar) => {
    const count = Number(bar.dataset.chartCount) || 0;
    bar.style.width = `${Math.round((count / maximum) * 100)}%`;
    bar.setAttribute("aria-label", `${count} findings`);
  });
  document.querySelectorAll("form[data-analysis-form]").forEach((form) => {
    form.addEventListener("submit", () => {
      const button = form.querySelector("button[type='submit'], button:not([type])");
      if (!button) return;
      button.disabled = true;
      button.setAttribute("aria-busy", "true");
      button.textContent = "Analysing…";
    });
  });
  document.querySelectorAll("[data-print]").forEach((button) => {
    button.addEventListener("click", () => window.print());
  });
});
