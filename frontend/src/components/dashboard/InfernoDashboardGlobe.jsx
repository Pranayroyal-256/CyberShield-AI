import React, { useMemo, useRef, useState } from 'react';
import { Link } from 'react-router-dom';
import { Canvas, useFrame } from '@react-three/fiber';
import { Line, OrbitControls, Stars } from '@react-three/drei';
import { Globe, Maximize2 } from 'lucide-react';
import * as THREE from 'three';

const GLOBE_RADIUS = 1.85;

function latLonToVec3(lat, lon, radius = GLOBE_RADIUS) {
  const phi = (90 - lat) * (Math.PI / 180);
  const theta = (lon + 180) * (Math.PI / 180);
  return new THREE.Vector3(
    -(radius * Math.sin(phi) * Math.cos(theta)),
    radius * Math.cos(phi),
    radius * Math.sin(phi) * Math.sin(theta)
  );
}

class GlobeWebGLErrorBoundary extends React.Component {
  constructor(props) {
    super(props);
    this.state = { hasError: false };
  }
  static getDerivedStateFromError() {
    return { hasError: true };
  }
  render() {
    if (this.state.hasError) {
      return (
        <div className="h-full w-full flex flex-col items-center justify-center p-4 text-center bg-[#080303]/90 rounded-xl border border-[#FF1744]/25">
          <Globe className="w-8 h-8 text-[#FF1744] mb-2" />
          <p className="text-xs text-[#F5F5F5] font-medium">3D WebGL preview unavailable in this browser context.</p>
          <p className="text-[11px] text-[#A8A8B3] mt-1">Open the dedicated 3D Threat Globe page for telemetry inspection.</p>
        </div>
      );
    }
    return this.props.children;
  }
}

function InfernoGlobeScene({ markers, onSelectMarker }) {
  const groupRef = useRef();

  useFrame((_, delta) => {
    if (groupRef.current) {
      groupRef.current.rotation.y += delta * 0.1;
    }
  });

  const gridLines = useMemo(() => {
    const lines = [];
    for (let lat = -60; lat <= 60; lat += 30) {
      const pts = [];
      for (let lon = -180; lon <= 180; lon += 12) {
        pts.push(latLonToVec3(lat, lon, GLOBE_RADIUS + 0.015));
      }
      lines.push(pts);
    }
    for (let lon = -180; lon < 180; lon += 30) {
      const pts = [];
      for (let lat = -90; lat <= 90; lat += 12) {
        pts.push(latLonToVec3(lat, lon, GLOBE_RADIUS + 0.015));
      }
      lines.push(pts);
    }
    return lines;
  }, []);

  const arcs = useMemo(() => {
    if (markers.length < 2) return [];
    const pairs = [];
    for (let i = 0; i < markers.length - 1; i++) {
      const a = latLonToVec3(markers[i].lat, markers[i].lon, GLOBE_RADIUS + 0.03);
      const b = latLonToVec3(markers[i + 1].lat, markers[i + 1].lon, GLOBE_RADIUS + 0.03);
      const mid = a.clone().add(b).multiplyScalar(0.5).normalize().multiplyScalar(GLOBE_RADIUS + 0.55);
      const curve = new THREE.QuadraticBezierCurve3(a, mid, b);
      pairs.push(curve.getPoints(28));
    }
    return pairs;
  }, [markers]);

  return (
    <>
      <ambientLight intensity={0.6} />
      <pointLight position={[5, 5, 5]} intensity={1.6} color="#FF1744" />
      <pointLight position={[-5, -4, -5]} intensity={1.1} color="#FF5722" />
      <Stars radius={45} depth={25} count={900} factor={2.2} fade speed={0.4} />

      <group ref={groupRef}>
        <mesh>
          <sphereGeometry args={[GLOBE_RADIUS, 40, 40]} />
          <meshStandardMaterial color="#160708" roughness={0.75} metalness={0.35} emissive="#0B0304" />
        </mesh>

        {/* Orange illuminated continent wireframe shell */}
        <mesh>
          <sphereGeometry args={[GLOBE_RADIUS + 0.04, 24, 24]} />
          <meshBasicMaterial color="#FF5722" transparent opacity={0.14} wireframe />
        </mesh>

        {/* Glowing orbital rings */}
        <mesh rotation={[Math.PI / 3, 0.4, 0]}>
          <torusGeometry args={[GLOBE_RADIUS + 0.42, 0.014, 12, 80]} />
          <meshBasicMaterial color="#FF1744" transparent opacity={0.55} />
        </mesh>
        <mesh rotation={[-Math.PI / 4, -0.5, 0.3]}>
          <torusGeometry args={[GLOBE_RADIUS + 0.56, 0.01, 12, 80]} />
          <meshBasicMaterial color="#FFB020" transparent opacity={0.35} />
        </mesh>

        {gridLines.map((pts, idx) => (
          <Line key={idx} points={pts} color="#FF1744" lineWidth={0.6} transparent opacity={0.25} />
        ))}

        {arcs.map((pts, idx) => (
          <Line key={`arc-${idx}`} points={pts} color="#FF5722" lineWidth={1.5} transparent opacity={0.75} />
        ))}

        {markers.map((m) => {
          const pos = latLonToVec3(m.lat, m.lon, GLOBE_RADIUS + 0.06);
          return (
            <mesh
              key={m.id}
              position={pos}
              onClick={(e) => {
                e.stopPropagation();
                onSelectMarker(m);
              }}
            >
              <sphereGeometry args={[0.075, 14, 14]} />
              <meshBasicMaterial color={m.is_simulated ? '#FFB020' : '#FF003C'} />
            </mesh>
          );
        })}
      </group>

      <OrbitControls enablePan={false} minDistance={3.1} maxDistance={6.6} />
    </>
  );
}

export default function InfernoDashboardGlobe({ globeData }) {
  const markers = globeData?.markers || [];
  const [selected, setSelected] = useState(null);
  const activeMarker = selected || markers[0] || null;

  return (
    <div className="inferno-glass rounded-2xl p-4 sm:p-5 flex flex-col justify-between h-full">
      <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
        <div className="flex items-center gap-2">
          <Globe className="w-4 h-4 text-[#FF1744]" />
          <h3 className="font-display text-sm uppercase tracking-wider text-[#F5F5F5]">
            3D Global Threat Intelligence
          </h3>
        </div>
        <Link
          to="/globe"
          className="inline-flex items-center gap-1 text-xs text-[#FF5722] hover:underline font-medium"
        >
          <span>Full Globe</span>
          <Maximize2 className="w-3.5 h-3.5" />
        </Link>
      </div>

      <div className="h-[260px] sm:h-[310px] w-full rounded-xl bg-[#080303] border border-[#FF1744]/25 overflow-hidden relative">
        <GlobeWebGLErrorBoundary>
          <Canvas camera={{ position: [0, 1.2, 4.9], fov: 44 }}>
            <InfernoGlobeScene markers={markers} onSelectMarker={setSelected} />
          </Canvas>
        </GlobeWebGLErrorBoundary>
        <div className="absolute bottom-2 left-2 right-2 flex flex-wrap items-center justify-between gap-2 pointer-events-none">
          <span className="px-2.5 py-1 rounded-lg bg-[#120707]/90 border border-[#FF1744]/30 text-[10px] font-mono text-[#A8A8B3]">
            Verified: {globeData?.verified_source_markers ?? 0} · Simulated Demo: {globeData?.simulated_markers ?? 0}
          </span>
        </div>
      </div>

      {activeMarker ? (
        <div className="mt-3 p-3 rounded-xl bg-[#080303]/85 border border-[#FF1744]/25 text-xs flex flex-col sm:flex-row sm:items-center justify-between gap-2">
          <div className="min-w-0">
            <p className="font-mono text-[#F5F5F5] truncate">{activeMarker.indicator}</p>
            <p className="text-[11px] text-[#A8A8B3] truncate">{activeMarker.location}</p>
          </div>
          <span
            className={`shrink-0 self-start sm:self-center px-2 py-0.5 rounded-full text-[10px] font-mono uppercase border ${
              activeMarker.is_simulated
                ? 'bg-[#FFB020]/15 text-[#FFB020] border-[#FFB020]/40'
                : 'bg-[#00FF9C]/15 text-[#00FF9C] border-[#00FF9C]/40'
            }`}
          >
            {activeMarker.is_simulated ? 'Simulated Demo' : 'Source-Reported'}
          </span>
        </div>
      ) : (
        <p className="mt-3 text-xs text-[#A8A8B3]">
          No geolocated threat markers available. Analyze a public IP or open Full Globe.
        </p>
      )}
    </div>
  );
}
