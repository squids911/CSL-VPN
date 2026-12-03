// Минимальный клиентский скрипт панели: подтверждения и подсказки.
document.addEventListener('submit', (e) => {
  const form = e.target;
  if (form.dataset.confirm && !confirm(form.dataset.confirm)) {
    e.preventDefault();
  }
});

// автоскрытие уведомлений
setTimeout(() => {
  document.querySelectorAll('.flash').forEach((el) => {
    el.style.transition = 'opacity .4s';
    el.style.opacity = '0.85';
  });
}, 6000);
