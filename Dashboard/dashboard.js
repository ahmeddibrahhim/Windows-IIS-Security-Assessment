(function () {
  'use strict';
  const severityOrder = ['High', 'Medium', 'Review'];
  const csvColumns = ['Asset', 'Category', 'Severity', 'Location', 'Observation', 'Action', 'Status'];

  function filterFindings(findings, filters) {
    const query = filters.search.trim().toLocaleLowerCase();
    return findings.filter(finding =>
      (!filters.asset || finding.Asset === filters.asset) &&
      (!filters.severity || finding.Severity === filters.severity) &&
      (!query || csvColumns.some(column => String(finding[column]).toLocaleLowerCase().includes(query)))
    ).sort((a, b) => severityOrder.indexOf(a.Severity) - severityOrder.indexOf(b.Severity));
  }

  function countBy(findings, field, value) {
    return findings.filter(finding => finding[field] === value).length;
  }

  function findingsCSV(findings) {
    const quote = value => '"' + String(value).replace(/"/g, '""') + '"';
    return [csvColumns, ...findings.map(finding => csvColumns.map(column => finding[column]))]
      .map(row => row.map(quote).join(',')).join('\r\n') + '\r\n';
  }

  if (typeof module !== 'undefined' && module.exports) {
    module.exports = { filterFindings, countBy, findingsCSV };
    return;
  }

  const data = window.IIS_SAMPLE_DATA;
  const controls = {
    asset: document.getElementById('asset-filter'),
    severity: document.getElementById('severity-filter'),
    search: document.getElementById('search')
  };

  function element(tag, text, className) {
    const node = document.createElement(tag);
    if (text !== undefined) node.textContent = text;
    if (className) node.className = className;
    return node;
  }

  function currentFilters() {
    return { asset: controls.asset.value, severity: controls.severity.value, search: controls.search.value };
  }

  function selectFilter(field, value) {
    controls[field].value = controls[field].value === value ? '' : value;
    render();
  }

  function chartRow(label, total, filterField) {
    const row = element('button', undefined, 'bar-row');
    row.type = 'button';
    row.setAttribute('aria-pressed', String(controls[filterField].value === label));
    row.setAttribute('aria-label', `${label}, ${total} ${total === 1 ? 'finding' : 'findings'}. Toggle filter.`);
    row.append(element('span', label, 'bar-label'), element('span', undefined, 'bar-track'), element('span', total, 'bar-value'));
    row.addEventListener('click', () => selectFilter(filterField, label));
    return row;
  }

  function appendSegment(track, severity, count, maximum) {
    if (!count) return;
    const segment = element('span', undefined, `bar-segment ${severity.toLowerCase()}`);
    segment.style.width = `${100 * count / Math.max(1, maximum)}%`;
    segment.setAttribute('aria-hidden', 'true');
    track.append(segment);
  }

  function renderAssetChart(findings) {
    const chart = document.getElementById('asset-chart');
    chart.replaceChildren();
    const maximum = Math.max(1, ...data.assets.map(asset => countBy(findings, 'Asset', asset.Asset)));
    for (const asset of data.assets) {
      const assetFindings = findings.filter(finding => finding.Asset === asset.Asset);
      const row = chartRow(asset.Asset, assetFindings.length, 'asset');
      const track = row.querySelector('.bar-track');
      for (const severity of severityOrder) appendSegment(track, severity, countBy(assetFindings, 'Severity', severity), maximum);
      chart.append(row);
    }
  }

  function renderSeverityChart(findings) {
    const chart = document.getElementById('severity-chart');
    chart.replaceChildren();
    const maximum = Math.max(1, ...severityOrder.map(severity => countBy(findings, 'Severity', severity)));
    for (const severity of severityOrder) {
      const count = countBy(findings, 'Severity', severity);
      const row = chartRow(severity, count, 'severity');
      appendSegment(row.querySelector('.bar-track'), severity, count, maximum);
      chart.append(row);
    }
  }

  function findingDescription(finding) {
    const cell = element('td');
    cell.append(element('span', finding.Observation));
    cell.append(element('span', finding.Location, 'finding-location'));
    const detail = element('details', undefined, 'finding-detail');
    detail.append(element('summary', 'Review recommended action'), element('p', finding.Action));
    detail.append(element('p', `Status: ${finding.Status} · Synthetic example`, 'finding-state'));
    cell.append(detail);
    return cell;
  }

  function renderFindings(findings) {
    const rows = document.getElementById('finding-rows');
    rows.replaceChildren();
    for (const finding of findings) {
      const row = element('tr');
      const severityCell = element('td');
      severityCell.append(element('span', finding.Severity, `severity ${finding.Severity.toLowerCase()}`));
      row.append(element('td', finding.Asset), severityCell, element('td', finding.Category), findingDescription(finding));
      rows.append(row);
    }
    document.getElementById('empty-state').hidden = findings.length !== 0;
  }

  function renderMetrics(findings) {
    const assets = new Set(findings.map(finding => finding.Asset)).size;
    document.getElementById('asset-count').textContent = assets;
    document.getElementById('finding-count').textContent = findings.length;
    document.getElementById('high-count').textContent = countBy(findings, 'Severity', 'High');
    document.getElementById('review-count').textContent = countBy(findings, 'Severity', 'Review');
    document.getElementById('result-status').textContent = `${findings.length} of ${data.findings.length} sample findings · ${assets} ${assets === 1 ? 'asset' : 'assets'} in view`;
    document.getElementById('export').disabled = findings.length === 0;
  }

  function render() {
    const findings = filterFindings(data.findings, currentFilters());
    renderMetrics(findings);
    renderAssetChart(findings);
    renderSeverityChart(findings);
    renderFindings(findings);
  }

  function exportVisible() {
    const findings = filterFindings(data.findings, currentFilters());
    const blob = new Blob(['\uFEFF', findingsCSV(findings)], { type: 'text/csv;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const link = element('a');
    link.href = url;
    link.download = 'synthetic-assessment-findings.csv';
    document.body.append(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  for (const asset of data.assets) controls.asset.append(element('option', asset.Asset));
  controls.asset.addEventListener('change', render);
  controls.severity.addEventListener('change', render);
  controls.search.addEventListener('input', render);
  document.getElementById('reset').addEventListener('click', () => {
    for (const control of Object.values(controls)) control.value = '';
    render();
  });
  document.getElementById('export').addEventListener('click', exportVisible);
  render();
}());
