import React, { useMemo, useRef } from 'react';
import { Canvas, useFrame } from '@react-three/fiber';
import { Line, OrbitControls, Stars } from '@react-three/drei';
import { useReducedMotion } from 'framer-motion';
import * as THREE from 'three';

const RADIUS = 2.1;

function latLonToVec3(lat, lon, radius = RADIUS) {
  const phi = (90 - lat) * (Math.PI / 180);
  const theta = (lon + 180) * (Math.PI / 180);
  return new THREE.Vector3(
    -(radius * Math.sin(phi) * Math.cos(theta)),
    radius * Math.cos(phi),
    radius * Math.sin(phi) * Math.sin(theta)
  );
}

const SEVERITY_COLORS = {
  critical: '#FF3355',
  high: '#A855F7',
  moderate: '#00F5FF',
  low: '#00FF9C',
};

function GlobeScene({ markers, selectedId, onSelectMarker, reducedMotion }) {
  const groupRef = useRef();

  useFrame((_, delta) => {
    if (!reducedMotion && groupRef.current) {
      groupRef.current.rotation.y += delta * 0.08;
    }
  });

  // Neon cyan latitude & longitude wireframe arcs
  const gridLines = useMemo(() => {
    const lines = [];
    for (let lat = -60; lat <= 60; lat += 30) {
      const pts = [];
      for (let lon = -180; lon <= 180; lon += 10) {
        pts.push(latLonToVec3(lat, lon, RADIUS + 0.01));
      }
      lines.push(pts);
    }
    for (let lon = -180; lon < 180; lon += 30) {
      const pts = [];
      for (let lat = -90; lat <= 90; lat += 10) {
        pts.push(latLonToVec3(lat, lon, RADIUS + 0.01));
      }
      lines.push(pts);
    }
    return lines;
  }, []);

  // Arc connections between consecutive markers
  const arcs = useMemo(() => {
    if (markers.length < 2) return [];
    const pairs = [];
    for (let i = 0; i < markers.length - 1; i++) {
      const a = latLonToVec3(markers[i].lat, markers[i].lon, RADIUS + 0.03);
      const b = latLonToVec3(markers[i + 1].lat, markers[i + 1].lon, RADIUS + 0.03);
      const mid = a.clone().add(b).multiplyScalar(0.5).normalize().multiplyScalar(RADIUS + 0.65);
      const curve = new THREE.QuadraticBezierCurve3(a, mid, b);
      pairs.push({
        pts: curve.getPoints(32),
        color: markers[i].is_simulated ? '#F59E0B' : '#00F5FF',
      });
    }
    return pairs;
  }, [markers]);

  return (
    <>
      <ambientLight intensity={0.6} />
      <pointLight position={[6, 6, 6]} intensity={1.4} color="#00F5FF" />
      <pointLight position={[-6, -4, -6]} intensity={1.0} color="#A855F7" />
      <Stars radius={50} depth={30} count={1400} factor={2.5} fade speed={reducedMotion ? 0 : 0.5} />

      <group ref={groupRef}>
        {/* Core dark globe */}
        <mesh>
          <sphereGeometry args={[RADIUS, 48, 48]} />
          <meshStandardMaterial
            color="#070B1E"
            roughness={0.75}
            metalness={0.35}
            emissive="#050817"
          />
        </mesh>

        {/* Outer holographic rim */}
        <mesh>
          <sphereGeometry args={[RADIUS + 0.06, 36, 36]} />
          <meshBasicMaterial color="#00F5FF" transparent opacity={0.06} wireframe />
        </mesh>

        {/* Latitude / Longitude lines */}
        {gridLines.map((pts, idx) => (
          <Line key={idx} points={pts} color="#00F5FF" lineWidth={0.7} transparent opacity={0.28} />
        ))}

        {/* Network arcs */}
        {arcs.map((arc, idx) => (
          <Line key={`arc-${idx}`} points={arc.pts} color={arc.color} lineWidth={1.3} transparent opacity={0.65} />
        ))}

        {/* Threat markers */}
        {markers.map((m) => {
          const pos = latLonToVec3(m.lat, m.lon, RADIUS + 0.05);
          const color = SEVERITY_COLORS[m.severity] || '#00F5FF';
          const isSelected = selectedId === m.id;
          return (
            <mesh
              key={m.id}
              position={pos}
              onClick={(e) => {
                e.stopPropagation();
                onSelectMarker(m);
              }}
            >
              <sphereGeometry args={[isSelected ? 0.095 : 0.065, 16, 16]} />
              <meshBasicMaterial color={color} />
            </mesh>
          );
        })}
      </group>

      <OrbitControls enablePan={false} minDistance={3.2} maxDistance={7.5} />
    </>
  );
}

export default function ThreatGlobeCanvas({ markers = [], selectedId, onSelectMarker }) {
  const reducedMotion = useReducedMotion();

  return (
    <div className="threat-globe-canvas w-full rounded-2xl bg-[#050510] border border-[#00F5FF]/25 overflow-hidden relative">
      <Canvas camera={{ position: [0, 1.4, 5.2], fov: 45 }} dpr={[1, 1.5]}>
        <GlobeScene
          markers={markers}
          selectedId={selectedId}
          onSelectMarker={onSelectMarker}
          reducedMotion={reducedMotion}
        />
      </Canvas>
      <div className="absolute bottom-3 left-3 right-3 sm:right-auto w-fit max-w-[calc(100%_-_1.5rem)] px-3 py-2 rounded-xl bg-[#0A0B1A]/85 border border-white/10 text-[10px] font-mono text-slate-300 pointer-events-none">
        <span className="sm:hidden">Drag to rotate · Pinch to zoom · Tap a marker</span>
        <span className="hidden sm:inline">Drag to rotate · Scroll to zoom · Click marker for provenance</span>
      </div>
    </div>
  );
}
