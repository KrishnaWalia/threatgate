export function escapeCsvCell(value) {
  const str = value === null || value === undefined ? '' : String(value);
  if (/[",\r\n]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

export function formatCsvContent(headers, rows) {
  const headerLine = headers.map(escapeCsvCell).join(',');
  const dataLines = rows.map((row) => headers.map((key) => escapeCsvCell(row?.[key])).join(','));
  return [headerLine, ...dataLines].join('\n');
}

export function downloadBlob(content, filename, mimeType = 'text/plain;charset=utf-8') {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  URL.revokeObjectURL(url);
}

export function exportRowsToCsv(headers, rows, filename) {
  const csv = formatCsvContent(headers, rows);
  downloadBlob(csv, filename, 'text/csv;charset=utf-8');
}

export function exportJsonFile(data, filename) {
  const json = JSON.stringify(data, null, 2);
  downloadBlob(json, filename, 'application/json;charset=utf-8');
}
