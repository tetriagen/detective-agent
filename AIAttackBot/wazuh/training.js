const pick = document.querySelector('#pick');
const go = document.querySelector('#go');
const state = document.querySelector('#state');
go.onclick = async () => {
  go.disabled = pick.disabled = true;
  state.textContent = 'Запись событий…';
  try {
    const response = await fetch('/training/' + pick.value, {
      method:'POST', headers:{'X-XS-Action':'replay-six'}, redirect:'error',
      signal:AbortSignal.timeout(15000)
    });
    const data = await response.json();
    if (response.status === 429) state.textContent = 'Подождите ' + data.retrySeconds + ' сек.';
    else if (response.status === 403) state.textContent = 'Доступ отклонён. Проверьте учётную запись Tailscale.';
    else if (!response.ok) throw Error();
    else state.textContent = 'ID прогона: ' + data.id + '\nВ журнал добавлено записей: ' +
      data.written + '. Ожидается тикетов: ' + data.tickets +
      '.\nФильтр Wazuh: data.xs_run: "' + data.id + '" AND data.xs_kind: "ticket"';
  } catch {
    state.textContent = 'Нет подтверждения. Перед повтором проверьте журнал приёмника.';
  } finally { go.disabled = pick.disabled = false; }
};