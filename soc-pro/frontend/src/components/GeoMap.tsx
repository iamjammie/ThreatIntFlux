"use client";

import "leaflet/dist/leaflet.css";
import { CircleMarker, MapContainer, TileLayer, Tooltip } from "react-leaflet";
import { VERDICT_COLORS } from "./ui";

// Rough country centroids, used only to place a country-level bubble on the map.
const CENTROIDS: Record<string, [number, number]> = {
  US: [39.8, -98.6], CA: [56.1, -106.3], MX: [23.6, -102.5], BR: [-14.2, -51.9], AR: [-38.4, -63.6], CL: [-35.7, -71.5],
  CO: [4.6, -74.3], PE: [-9.2, -75.0], VE: [6.4, -66.6], GB: [54.0, -2.0], IE: [53.4, -8.2], FR: [46.2, 2.2],
  DE: [51.2, 10.4], NL: [52.1, 5.3], BE: [50.5, 4.5], LU: [49.8, 6.1], ES: [40.5, -3.7], PT: [39.4, -8.2],
  IT: [41.9, 12.6], CH: [46.8, 8.2], AT: [47.5, 14.6], PL: [51.9, 19.1], CZ: [49.8, 15.5], SK: [48.7, 19.7],
  HU: [47.2, 19.5], RO: [45.9, 25.0], BG: [42.7, 25.5], GR: [39.1, 21.8], SE: [60.1, 18.6], NO: [60.5, 8.5],
  FI: [61.9, 25.7], DK: [56.3, 9.5], EE: [58.6, 25.0], LV: [56.9, 24.6], LT: [55.2, 23.9], UA: [48.4, 31.2],
  BY: [53.7, 27.9], MD: [47.4, 28.4], RS: [44.0, 21.0], HR: [45.1, 15.2], SI: [46.2, 14.9], RU: [61.5, 105.3],
  TR: [39.0, 35.2], IL: [31.0, 34.9], SA: [23.9, 45.1], AE: [23.4, 53.8], IR: [32.4, 53.7], IQ: [33.2, 43.7],
  EG: [26.8, 30.8], ZA: [-30.6, 22.9], NG: [9.1, 8.7], KE: [-0.02, 37.9], MA: [31.8, -7.1], DZ: [28.0, 1.7],
  IN: [20.6, 79.0], PK: [30.4, 69.3], BD: [23.7, 90.4], CN: [35.9, 104.2], HK: [22.3, 114.2], TW: [23.7, 121.0],
  JP: [36.2, 138.3], KR: [35.9, 127.8], KP: [40.3, 127.5], VN: [14.1, 108.3], TH: [15.9, 101.0], MY: [4.2, 102.0],
  SG: [1.35, 103.8], ID: [-0.8, 113.9], PH: [12.9, 121.8], KZ: [48.0, 66.9], AU: [-25.3, 133.8], NZ: [-40.9, 174.9],
  SC: [-4.7, 55.5], PA: [8.5, -80.8], IS: [65.0, -19.0], CY: [35.1, 33.4], GE: [42.3, 43.4], AM: [40.1, 45.0],
};

type Country = { country_code: string; count: number };
type Point = { id: number; defanged: string; verdict: string; latitude: number; longitude: number; country_code?: string; geo_source?: string };

export default function GeoMap({ countries, points }: { countries: Country[]; points: Point[] }) {
  const max = Math.max(1, ...countries.map((c) => c.count));
  return (
    <MapContainer center={[25, 10]} zoom={2} minZoom={1} scrollWheelZoom={false} style={{ height: 420, width: "100%" }} worldCopyJump>
      <TileLayer url="https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png"
        attribution='&copy; <a href="https://www.openstreetmap.org/copyright">OpenStreetMap</a> contributors' />
      {countries.filter((c) => CENTROIDS[c.country_code]).map((c) => (
        <CircleMarker key={c.country_code} center={CENTROIDS[c.country_code]} radius={6 + 18 * Math.sqrt(c.count / max)}
          pathOptions={{ color: "#191919", weight: 2, fillColor: "#338ced", fillOpacity: 0.55 }}>
          <Tooltip>{c.country_code}: {c.count} flagged indicator{c.count === 1 ? "" : "s"} (country-level, approximate)</Tooltip>
        </CircleMarker>
      ))}
      {points.map((p) => (
        <CircleMarker key={p.id} center={[p.latitude, p.longitude]} radius={5}
          pathOptions={{ color: "#191919", weight: 2, fillColor: VERDICT_COLORS[p.verdict] || "#9c9c9c", fillOpacity: 0.95 }}>
          <Tooltip>{p.defanged} - {p.verdict} - approximate location per {p.geo_source || "source"}</Tooltip>
        </CircleMarker>
      ))}
    </MapContainer>
  );
}
