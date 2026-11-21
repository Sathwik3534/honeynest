"use client";

import type { FeatureCollection, Geometry, Position } from "geojson";
import { CircleMarker, GeoJSON, MapContainer, Tooltip } from "react-leaflet";
import { feature } from "topojson-client";
import type { GeometryCollection, Topology } from "topojson-specification";
import countries110m from "world-atlas/countries-110m.json";
import { flag } from "@/lib/utils";

// Country outlines are bundled (no third-party tile server): no viewer IP leaks to a map CDN and
// the CSP can keep img-src/connect-src at 'self'.
const topo = countries110m as unknown as Topology<{ countries: GeometryCollection }>;
const ALL = feature(topo, topo.objects.countries) as FeatureCollection<Geometry>;

/** Rings that cross the antimeridian jump from +180 to -180 and Leaflet would draw a line across
 *  the whole map. Unwrap longitudes so each ring is continuous (it may extend past ±180). */
function unwrapRing(ring: Position[]): Position[] {
  let offset = 0;
  return ring.map((pt, i) => {
    const prev = ring[i - 1];
    if (prev && pt[0] !== undefined && prev[0] !== undefined) {
      const d = pt[0] - prev[0];
      if (d > 180) offset -= 360;
      else if (d < -180) offset += 360;
    }
    return [(pt[0] ?? 0) + offset, pt[1] ?? 0];
  });
}

function unwrap(g: Geometry): Geometry {
  if (g.type === "Polygon") return { ...g, coordinates: g.coordinates.map(unwrapRing) };
  if (g.type === "MultiPolygon")
    return { ...g, coordinates: g.coordinates.map((poly) => poly.map(unwrapRing)) };
  return g;
}
// Antarctica (ISO numeric 010) spans the whole Mercator width and renders as stripes; drop it.
const WORLD: FeatureCollection<Geometry> = {
  ...ALL,
  features: ALL.features.filter((f) => f.id !== "010").map((f) => ({ ...f, geometry: unwrap(f.geometry) })),
};

export interface MapPoint {
  lat: number;
  lon: number;
  country: string | null;
  count: number;
  key?: string;
  recent?: boolean;
}

export default function AttackMap({ points, height = 320 }: { points: MapPoint[]; height?: number }) {
  const max = Math.max(1, ...points.map((p) => p.count));
  return (
    <div style={{ height }} className="overflow-hidden rounded-md border">
      <MapContainer
        center={[25, 10]}
        zoom={1.4}
        minZoom={1}
        maxZoom={6}
        zoomSnap={0.2}
        worldCopyJump
        maxBounds={[
          [-75, -240],
          [85, 240],
        ]}
        attributionControl={false}
        style={{ height: "100%", width: "100%" }}
        scrollWheelZoom={false}
      >
        <GeoJSON
          data={WORLD}
          style={() => ({ className: "hn-land", weight: 0.6, fillOpacity: 1 })}
          interactive={false}
        />
        {points.map((p, i) => (
          <CircleMarker
            key={p.key ?? `${p.lat},${p.lon},${i}`}
            center={[p.lat, p.lon]}
            radius={4 + 14 * Math.sqrt(p.count / max)}
            pathOptions={{
              className: p.recent ? "hn-marker hn-marker-recent" : "hn-marker",
              fillOpacity: 0.45,
              weight: 1,
            }}
          >
            <Tooltip>
              {/* country code is validated to [A-Z]{2} by flag(); count is a number */}
              {flag(p.country)} {p.country ?? "??"} · {p.count.toLocaleString()} events
            </Tooltip>
          </CircleMarker>
        ))}
      </MapContainer>
    </div>
  );
}
