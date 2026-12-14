(() => {
  const root = document.querySelector('[data-scan-id]');
  if (!root || !['queued', 'cloning', 'scanning'].includes(root.dataset.scanStatus)) return;

  const id = root.dataset.scanId;
  const statusEl = document.getElementById('scan-status');
  const progressEl = document.getElementById('scan-progress');
  const messageEl = document.getElementById('scan-message');
  const errorEl = document.getElementById('scan-error');
  const resultEl = document.getElementById('scan-result');
  const refreshEl = document.getElementById('scan-refresh');

  function addResultLink(href, label, secondary = false) {
    const link = document.createElement('a');
    link.className = secondary ? 'btn btn-outline-light' : 'btn btn-dark';
    link.href = href;
    link.textContent = label;
    resultEl.appendChild(link);
    return link;
  }

  async function poll() {
    try {
      const response = await fetch(`/api/web-scans/${encodeURIComponent(id)}`, {
        headers: { Accept: 'application/json' },
        credentials: 'same-origin',
      });
      if (!response.ok) throw new Error('Status request failed');
      const data = await response.json();
      statusEl.textContent = String(data.status).toUpperCase();
      progressEl.style.width = `${data.progress}%`;
      progressEl.textContent = `${data.progress}%`;
      messageEl.textContent = data.message;
      if (data.error) {
        errorEl.hidden = false;
        errorEl.textContent = data.error;
      }
      if (data.status === 'completed' && data.run_id) {
        resultEl.replaceChildren();
        addResultLink(`/runs/${data.run_id}`, 'Open detailed assessment');
        addResultLink(`/runs/${data.run_id}/report`, 'View report', true);
        refreshEl.textContent = 'Assessment complete.';
        return;
      }
      if (data.status === 'failed') {
        refreshEl.textContent = 'The assessment failed. Review the error above and submit a new scan if needed.';
        return;
      }
    } catch (_) {
      messageEl.textContent = 'Status refresh temporarily unavailable. Retrying…';
    }
    window.setTimeout(poll, 3000);
  }
  poll();
})();
