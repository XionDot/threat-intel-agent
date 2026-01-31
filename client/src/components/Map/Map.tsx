import { useEffect, useRef } from 'react';
import L from 'leaflet';
import 'leaflet/dist/leaflet.css';
import './Map.css';

interface MapProps {
  lat: number;
  lon: number;
  label?: string;
}

export function MiniMap({ lat, lon, label }: MapProps) {
  const mapRef = useRef<HTMLDivElement>(null);
  const mapInstanceRef = useRef<L.Map | null>(null);

  useEffect(() => {
    if (!mapRef.current || mapInstanceRef.current) return;

    // Create map
    const map = L.map(mapRef.current, {
      center: [lat, lon],
      zoom: 4,
      zoomControl: false,
      attributionControl: false,
      dragging: false,
      scrollWheelZoom: false,
      doubleClickZoom: false,
      touchZoom: false,
    });

    // Add tile layer (using CartoDB for dark/light mode support)
    const isDark = document.documentElement.getAttribute('data-theme') === 'dark';
    const tileUrl = isDark
      ? 'https://{s}.basemaps.cartocdn.com/dark_all/{z}/{x}/{y}{r}.png'
      : 'https://{s}.basemaps.cartocdn.com/light_all/{z}/{x}/{y}{r}.png';

    L.tileLayer(tileUrl, {
      maxZoom: 19,
    }).addTo(map);

    // Add marker
    const marker = L.circleMarker([lat, lon], {
      radius: 8,
      fillColor: '#FF3B30',
      color: '#FFFFFF',
      weight: 2,
      opacity: 1,
      fillOpacity: 0.8,
    }).addTo(map);

    if (label) {
      marker.bindTooltip(label, {
        permanent: false,
        direction: 'top',
        offset: [0, -10],
      });
    }

    mapInstanceRef.current = map;

    return () => {
      map.remove();
      mapInstanceRef.current = null;
    };
  }, [lat, lon, label]);

  // Update tile layer when theme changes
  useEffect(() => {
    const observer = new MutationObserver(() => {
      if (mapInstanceRef.current) {
        const isDark = document.documentElement.getAttribute('data-theme') === 'dark';
        const tileUrl = isDark
          ? 'https://{s}.basemaps.cartocdn.com/dark_all/{z}/{x}/{y}{r}.png'
          : 'https://{s}.basemaps.cartocdn.com/light_all/{z}/{x}/{y}{r}.png';

        mapInstanceRef.current.eachLayer((layer) => {
          if (layer instanceof L.TileLayer) {
            mapInstanceRef.current?.removeLayer(layer);
          }
        });

        L.tileLayer(tileUrl, { maxZoom: 19 }).addTo(mapInstanceRef.current);
      }
    });

    observer.observe(document.documentElement, {
      attributes: true,
      attributeFilter: ['data-theme'],
    });

    return () => observer.disconnect();
  }, []);

  return (
    <div className="mini-map-container">
      <div ref={mapRef} className="mini-map" />
      {label && <span className="map-label">{label}</span>}
    </div>
  );
}
