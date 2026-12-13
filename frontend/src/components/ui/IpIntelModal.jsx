import { useState, useEffect, useCallback } from 'react';
import Modal from './Modal';
import { LoadingSkeleton, ErrorRetryBanner } from './LoadingState';
import { GEOIP_API_URL } from '../../config/env';

function isReservedTestIp(ip) {
  if (!ip) return true;
  return (
    ip.startsWith('127.') ||
    ip.startsWith('10.') ||
    ip.startsWith('192.168.') ||
    ip.startsWith('192.0.2.') ||
    ip.startsWith('198.51.100.') ||
    ip.startsWith('203.0.113.') ||
    ip === '::1'
  );
}

export default function IpIntelModal({ ip, onClose }) {
  const [targetIp, setTargetIp] = useState(ip || '');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [intel, setIntel] = useState(null);

  useEffect(() => {
    if (ip) setTargetIp(ip);
  }, [ip]);

  const fetchIntel = useCallback(async (lookupIp) => {
    if (!lookupIp) return;
    setLoading(true);
    setError('');
    setIntel(null);

    if (isReservedTestIp(lookupIp)) {
      setIntel({
        ip: lookupIp,
        reserved: true,
        country: 'RFC-5737 / Internal Sandbox Network',
        city: 'Simulated WAF Testbed',
        org: 'ThreatGate Security Lab Range',
        asn: 'AS64496 (Documentation)',
        timezone: 'UTC',
      });
      setLoading(false);
      return;
    }

    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 6000);
    try {
      const response = await fetch(`${GEOIP_API_URL}/${encodeURIComponent(lookupIp)}`, {
        signal: controller.signal,
      });
      if (!response.ok) {
        throw new Error(`Third-party GeoIP API returned HTTP ${response.status}`);
      }
      const data = await response.json();
      if (data.success === false) {
        throw new Error(data.message || 'IP lookup failed.');
      }
      setIntel({
        ip: data.ip || lookupIp,
        reserved: false,
        country: `${data.country || 'Unknown'} (${data.country_code || '—'})`,
        city: `${data.city || '—'}, ${data.region || ''}`,
        org: data.connection?.org || data.connection?.isp || 'Unknown ISP',
        asn: data.connection?.asn ? `AS${data.connection.asn}` : '—',
        timezone: data.timezone?.id || 'UTC',
        coords:
          data.latitude && data.longitude ? `${data.latitude}, ${data.longitude}` : null,
      });
    } catch (err) {
      setError(err.name === 'AbortError' ? 'GeoIP lookup timed out.' : err.message || 'Could not reach GeoIP API.');
    } finally {
      clearTimeout(timeout);
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    if (ip) {
      fetchIntel(ip);
    }
  }, [ip, fetchIntel]);

  return (
    <Modal open={Boolean(ip)} title={`🌍 Third-Party IP Threat Intel // ${targetIp}`} onClose={onClose}>
      <div className="space-y-4 font-mono text-xs">
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-muted">Live Public API Test:</span>
          {['8.8.8.8', '1.1.1.1', '185.220.101.14', ip].filter(Boolean).map((sample) => (
            <button
              key={sample}
              type="button"
              onClick={() => {
                setTargetIp(sample);
                fetchIntel(sample);
              }}
              className={`px-2 py-1 rounded border transition-colors ${
                targetIp === sample
                  ? 'border-brand bg-brand/15 text-brand'
                  : 'border-border bg-surface2 text-muted hover:text-ink'
              }`}
            >
              {sample}
            </button>
          ))}
        </div>

        {loading && <LoadingSkeleton rows={3} label={`Querying ${GEOIP_API_URL}/${targetIp} via fetch()…`} />}
        {error && <ErrorRetryBanner message={error} onRetry={() => fetchIntel(targetIp)} />}

        {intel && !loading && (
          <div className="bg-base/70 border border-border rounded-xl p-4 space-y-2">
            <div className="flex justify-between">
              <span className="text-muted">IP Address</span>
              <span className="text-brand font-bold">{intel.ip}</span>
            </div>
            <div className="flex justify-between">
              <span className="text-muted">Country</span>
              <span className="text-ink">{intel.country}</span>
            </div>
            <div className="flex justify-between">
              <span className="text-muted">City / Region</span>
              <span className="text-ink">{intel.city}</span>
            </div>
            <div className="flex justify-between">
              <span className="text-muted">ISP / Organization</span>
              <span className="text-ink text-right max-w-[240px] truncate">{intel.org}</span>
            </div>
            <div className="flex justify-between">
              <span className="text-muted">ASN</span>
              <span className="text-accent">{intel.asn}</span>
            </div>
            {intel.coords && (
              <div className="flex justify-between">
                <span className="text-muted">Coordinates</span>
                <span className="text-ink">{intel.coords}</span>
              </div>
            )}
            <div className="flex justify-between">
              <span className="text-muted">Timezone</span>
              <span className="text-ink">{intel.timezone}</span>
            </div>
            {intel.reserved && (
              <p className="text-[11px] text-warn pt-2 border-t border-border/60">
                Note: RFC-5737 / private range used for safe local simulation. Click 8.8.8.8 or 1.1.1.1 above for a live internet GeoIP fetch!
              </p>
            )}
          </div>
        )}
      </div>
    </Modal>
  );
}
