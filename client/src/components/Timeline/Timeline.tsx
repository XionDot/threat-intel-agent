import type { EnrichmentResult } from '@threat-intel/shared';
import './Timeline.css';

interface TimelineProps {
  enrichments: EnrichmentResult[];
}

interface TimelineEvent {
  date: Date;
  label: string;
  source: string;
  type: 'first_seen' | 'last_seen' | 'breach' | 'report';
}

export function Timeline({ enrichments }: TimelineProps) {
  const events = extractTimelineEvents(enrichments);

  if (events.length === 0) return null;

  // Sort by date
  events.sort((a, b) => a.date.getTime() - b.date.getTime());

  const minDate = events[0].date;
  const maxDate = events[events.length - 1].date;
  const range = maxDate.getTime() - minDate.getTime();

  return (
    <div className="timeline-section">
      <h3 className="timeline-title">
        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
          <circle cx="12" cy="12" r="10"/>
          <polyline points="12 6 12 12 16 14"/>
        </svg>
        Activity Timeline
      </h3>

      <div className="timeline-container">
        <div className="timeline-track" />

        {events.map((event, index) => {
          const position = range > 0
            ? ((event.date.getTime() - minDate.getTime()) / range) * 100
            : 50;

          return (
            <div
              key={index}
              className={`timeline-event event-${event.type}`}
              style={{ left: `${Math.max(5, Math.min(95, position))}%` }}
              title={`${event.label} - ${event.source}`}
            >
              <div className="event-dot" />
              <div className="event-tooltip">
                <span className="event-date">{formatDate(event.date)}</span>
                <span className="event-label">{event.label}</span>
                <span className="event-source">{event.source}</span>
              </div>
            </div>
          );
        })}
      </div>

      <div className="timeline-labels">
        <span className="timeline-label-start">{formatDate(minDate)}</span>
        <span className="timeline-label-end">{formatDate(maxDate)}</span>
      </div>

      <div className="timeline-legend">
        <span className="legend-item">
          <span className="legend-dot first_seen" /> First Seen
        </span>
        <span className="legend-item">
          <span className="legend-dot last_seen" /> Last Seen
        </span>
        <span className="legend-item">
          <span className="legend-dot breach" /> Breach
        </span>
        <span className="legend-item">
          <span className="legend-dot report" /> Report
        </span>
      </div>
    </div>
  );
}

function extractTimelineEvents(enrichments: EnrichmentResult[]): TimelineEvent[] {
  const events: TimelineEvent[] = [];

  for (const e of enrichments) {
    if (e.error) continue;

    const details = e.details || {};

    // Check for various date fields
    const dateFields: Array<{ key: string; type: TimelineEvent['type']; label: string }> = [
      { key: 'firstSeen', type: 'first_seen', label: 'First seen' },
      { key: 'first_seen', type: 'first_seen', label: 'First seen' },
      { key: 'firstseen', type: 'first_seen', label: 'First seen' },
      { key: 'lastSeen', type: 'last_seen', label: 'Last seen' },
      { key: 'last_seen', type: 'last_seen', label: 'Last seen' },
      { key: 'lastseen', type: 'last_seen', label: 'Last seen' },
      { key: 'lastUpdate', type: 'last_seen', label: 'Last updated' },
      { key: 'dateAdded', type: 'report', label: 'Added to database' },
      { key: 'firstBreach', type: 'breach', label: 'First breach' },
      { key: 'latestBreach', type: 'breach', label: 'Latest breach' },
    ];

    for (const field of dateFields) {
      const value = details[field.key];
      if (value && typeof value === 'string') {
        const date = parseDate(value);
        if (date) {
          events.push({
            date,
            label: field.label,
            source: formatSourceName(e.source),
            type: field.type,
          });
        }
      }
    }
  }

  return events;
}

function parseDate(value: string): Date | null {
  // Try various date formats
  const date = new Date(value);
  if (!isNaN(date.getTime())) {
    return date;
  }

  // Try YYYY-MM-DD format
  const match = value.match(/^(\d{4})-(\d{2})-(\d{2})/);
  if (match) {
    return new Date(parseInt(match[1]), parseInt(match[2]) - 1, parseInt(match[3]));
  }

  return null;
}

function formatDate(date: Date): string {
  return date.toLocaleDateString('en-US', {
    year: 'numeric',
    month: 'short',
    day: 'numeric',
  });
}

function formatSourceName(source: string): string {
  const names: Record<string, string> = {
    virustotal: 'VirusTotal',
    abuseipdb: 'AbuseIPDB',
    ipgeolocation: 'IP Geolocation',
    greynoise: 'GreyNoise',
    urlhaus: 'URLhaus',
    threatfox: 'ThreatFox',
    shodan: 'Shodan',
    urlscan: 'URLScan.io',
    otx: 'AlienVault OTX',
    hibp: 'Have I Been Pwned',
  };
  return names[source] || source;
}
