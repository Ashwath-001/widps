import { useEffect, useRef, useState } from 'react';
import * as THREE from 'three';
import { ShieldCheck } from 'lucide-react';
import { usePrefersReducedMotion } from '../../hooks/usePrefersReducedMotion';

export type GuardianThreatLevel = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';

export interface CyberSentinel3DProps {
  threatLevel: GuardianThreatLevel;
  packetsPerSecond: number;
  activeAlerts: number;
  activeQuarantines: number;
  containmentMode: string;
}

const LEVEL_PALETTE: Record<
  GuardianThreatLevel,
  { primary: number; accent: number; css: string; label: string }
> = {
  LOW: { primary: 0x38bdf8, accent: 0x22d3ee, css: '#38bdf8', label: 'PERIMETER NOMINAL' },
  MEDIUM: { primary: 0xf59e0b, accent: 0xfbbf24, css: '#f59e0b', label: 'ELEVATED VIGILANCE' },
  HIGH: { primary: 0xf97316, accent: 0xfb923c, css: '#f97316', label: 'ACTIVE INTERCEPTION' },
  CRITICAL: { primary: 0xef4444, accent: 0xf87171, css: '#ef4444', label: 'CRITICAL ALERT LOCK' },
};

function addEdgeLines(
  parent: THREE.Object3D,
  geometry: THREE.BufferGeometry,
  material: THREE.LineBasicMaterial,
  pos?: [number, number, number],
  rot?: [number, number, number]
) {
  const edges = new THREE.EdgesGeometry(geometry, 24);
  const lines = new THREE.LineSegments(edges, material);
  if (pos) lines.position.set(...pos);
  if (rot) lines.rotation.set(...rot);
  parent.add(lines);
  return { edges, lines };
}

export default function CyberSentinel3D({
  threatLevel,
  packetsPerSecond,
  activeAlerts,
  activeQuarantines,
  containmentMode,
}: CyberSentinel3DProps) {
  const mountRef = useRef<HTMLDivElement | null>(null);
  const reducedMotion = usePrefersReducedMotion();
  const [webglError, setWebglError] = useState(false);

  const threatRef = useRef(threatLevel);
  threatRef.current = threatLevel;

  const ppsRef = useRef(packetsPerSecond);
  ppsRef.current = packetsPerSecond;

  const pulseRef = useRef(0);
  const pointerRef = useRef({ x: 0, y: 0, hovering: false });

  useEffect(() => {
    const el = mountRef.current;
    if (!el) return;

    let renderer: THREE.WebGLRenderer;
    try {
      renderer = new THREE.WebGLRenderer({ antialias: true, alpha: true, powerPreference: 'high-performance' });
    } catch {
      setWebglError(true);
      return;
    }

    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    renderer.setPixelRatio(dpr);
    renderer.toneMapping = THREE.ACESFilmicToneMapping;
    renderer.toneMappingExposure = 1.18;
    renderer.domElement.style.width = '100%';
    renderer.domElement.style.height = '100%';
    renderer.domElement.style.display = 'block';
    el.innerHTML = '';
    el.appendChild(renderer.domElement);

    const scene = new THREE.Scene();
    const camera = new THREE.PerspectiveCamera(40, Math.max(el.clientWidth, 1) / Math.max(el.clientHeight, 1), 0.1, 100);
    camera.position.set(0, 0.95, 5.1);
    camera.lookAt(0, 0.65, 0);

    // Lighting rig for crisp metallic & emissive highlights
    const ambient = new THREE.AmbientLight(0x94a3b8, 0.75);
    scene.add(ambient);

    const keyLight = new THREE.DirectionalLight(0xe0f2fe, 1.8);
    keyLight.position.set(3.2, 5.0, 4.5);
    scene.add(keyLight);

    const rimLight = new THREE.DirectionalLight(0x38bdf8, 1.4);
    rimLight.position.set(-4.0, 2.5, -3.0);
    scene.add(rimLight);

    const coreLight = new THREE.PointLight(0x38bdf8, 3.2, 7.5, 1.6);
    coreLight.position.set(0, 0.85, 0.6);
    scene.add(coreLight);

    // Shared materials (mutated smoothly for live threat level transitions)
    const armorMat = new THREE.MeshStandardMaterial({
      color: 0x0f172a,
      metalness: 0.78,
      roughness: 0.28,
    });
    const trimMat = new THREE.MeshStandardMaterial({
      color: 0x1e293b,
      metalness: 0.85,
      roughness: 0.2,
    });
    const glowColor = new THREE.Color(LEVEL_PALETTE[threatRef.current].primary);
    const emissiveMat = new THREE.MeshStandardMaterial({
      color: glowColor,
      emissive: glowColor,
      emissiveIntensity: 1.5,
      metalness: 0.3,
      roughness: 0.2,
    });
    const wireMat = new THREE.LineBasicMaterial({
      color: glowColor.clone(),
      transparent: true,
      opacity: 0.65,
    });
    const holoMat = new THREE.MeshBasicMaterial({
      color: glowColor.clone(),
      transparent: true,
      opacity: 0.22,
      wireframe: true,
    });
    const ringMat = new THREE.MeshBasicMaterial({
      color: glowColor.clone(),
      transparent: true,
      opacity: 0.75,
      side: THREE.DoubleSide,
    });

    const disposables: { dispose: () => void }[] = [armorMat, trimMat, emissiveMat, wireMat, holoMat, ringMat];
    const trackGeo = <T extends THREE.BufferGeometry>(g: T): T => {
      disposables.push(g);
      return g;
    };

    // Root container for articulated Cyber Guardian
    const root = new THREE.Group();
    scene.add(root);

    // --- Pedestal Hologram Base ---
    const pedestalGroup = new THREE.Group();
    pedestalGroup.position.set(0, -1.05, 0);
    root.add(pedestalGroup);

    const baseDiscGeo = trackGeo(new THREE.CylinderGeometry(1.35, 1.52, 0.14, 6));
    const baseDisc = new THREE.Mesh(baseDiscGeo, armorMat);
    pedestalGroup.add(baseDisc);
    disposables.push(addEdgeLines(pedestalGroup, baseDiscGeo, wireMat).edges);

    const outerReticleGeo = trackGeo(new THREE.RingGeometry(1.55, 1.66, 6));
    const outerReticle = new THREE.Mesh(outerReticleGeo, ringMat);
    outerReticle.rotation.x = -Math.PI / 2;
    outerReticle.position.y = 0.08;
    pedestalGroup.add(outerReticle);

    const innerReticleGeo = trackGeo(new THREE.RingGeometry(0.95, 1.03, 32));
    const innerReticle = new THREE.Mesh(innerReticleGeo, ringMat);
    innerReticle.rotation.x = -Math.PI / 2;
    innerReticle.position.y = 0.1;
    pedestalGroup.add(innerReticle);

    // --- Articulated Figure Group (hovers above pedestal) ---
    const guardian = new THREE.Group();
    guardian.position.set(0, 0.22, 0);
    root.add(guardian);

    // Lower spine / pelvis
    const pelvisGeo = trackGeo(new THREE.CylinderGeometry(0.32, 0.22, 0.45, 6));
    const pelvis = new THREE.Mesh(pelvisGeo, trimMat);
    pelvis.position.set(0, -0.35, 0);
    guardian.add(pelvis);
    disposables.push(addEdgeLines(pelvis, pelvisGeo, wireMat).edges);

    // Sculpted Armored Torso
    const torsoGeo = trackGeo(new THREE.CylinderGeometry(0.56, 0.34, 0.92, 6));
    const torso = new THREE.Mesh(torsoGeo, armorMat);
    torso.position.set(0, 0.32, 0);
    guardian.add(torso);
    disposables.push(addEdgeLines(torso, torsoGeo, wireMat).edges);

    // Holographic outer ribcage shell
    const ribShellGeo = trackGeo(new THREE.CylinderGeometry(0.64, 0.42, 0.78, 6));
    const ribShell = new THREE.Mesh(ribShellGeo, holoMat);
    ribShell.position.set(0, 0.34, 0);
    guardian.add(ribShell);

    // Reactor Chest Core + Gyroscope Rings
    const coreGroup = new THREE.Group();
    coreGroup.position.set(0, 0.42, 0.38);
    guardian.add(coreGroup);

    const coreGeo = trackGeo(new THREE.IcosahedronGeometry(0.18, 1));
    const coreMesh = new THREE.Mesh(coreGeo, emissiveMat);
    coreGroup.add(coreMesh);

    const coreBezelGeo = trackGeo(new THREE.TorusGeometry(0.24, 0.022, 10, 32));
    const coreBezel = new THREE.Mesh(coreBezelGeo, trimMat);
    coreGroup.add(coreBezel);

    // Helmet / Head Unit
    const headGroup = new THREE.Group();
    headGroup.position.set(0, 1.08, 0.02);
    guardian.add(headGroup);

    const craniumGeo = trackGeo(new THREE.DodecahedronGeometry(0.34, 0));
    const cranium = new THREE.Mesh(craniumGeo, armorMat);
    cranium.scale.set(0.92, 1.12, 1.04);
    headGroup.add(cranium);
    const craniumEdges = addEdgeLines(headGroup, craniumGeo, wireMat);
    craniumEdges.lines.scale.copy(cranium.scale);
    disposables.push(craniumEdges.edges);

    // Glowing Cyber Visor
    const visorGeo = trackGeo(new THREE.BoxGeometry(0.46, 0.11, 0.24));
    const visor = new THREE.Mesh(visorGeo, emissiveMat);
    visor.position.set(0, 0.02, 0.22);
    headGroup.add(visor);

    // Floating Halo Crown
    const haloGeo = trackGeo(new THREE.TorusGeometry(0.45, 0.015, 8, 48));
    const halo = new THREE.Mesh(haloGeo, ringMat);
    halo.rotation.x = Math.PI / 2 - 0.14;
    halo.position.set(0, 0.48, -0.02);
    headGroup.add(halo);

    // Articulated Pauldrons & Floating Arms
    const pauldronGeo = trackGeo(new THREE.OctahedronGeometry(0.24, 0));
    const forearmGeo = trackGeo(new THREE.BoxGeometry(0.16, 0.56, 0.18));

    const leftArm = new THREE.Group();
    leftArm.position.set(-0.76, 0.52, 0.04);
    guardian.add(leftArm);
    const leftPauldron = new THREE.Mesh(pauldronGeo, trimMat);
    leftPauldron.scale.set(1.1, 0.85, 1.0);
    leftArm.add(leftPauldron);
    disposables.push(addEdgeLines(leftPauldron, pauldronGeo, wireMat).edges);
    const leftForearm = new THREE.Mesh(forearmGeo, armorMat);
    leftForearm.position.set(-0.08, -0.46, 0.1);
    leftForearm.rotation.set(-0.22, 0, -0.14);
    leftArm.add(leftForearm);
    disposables.push(addEdgeLines(leftForearm, forearmGeo, wireMat).edges);

    const rightArm = new THREE.Group();
    rightArm.position.set(0.76, 0.52, 0.04);
    guardian.add(rightArm);
    const rightPauldron = new THREE.Mesh(pauldronGeo, trimMat);
    rightPauldron.scale.set(1.1, 0.85, 1.0);
    rightArm.add(rightPauldron);
    disposables.push(addEdgeLines(rightPauldron, pauldronGeo, wireMat).edges);
    const rightForearm = new THREE.Mesh(forearmGeo, armorMat);
    rightForearm.position.set(0.08, -0.46, 0.1);
    rightForearm.rotation.set(-0.22, 0, 0.14);
    rightArm.add(rightForearm);
    disposables.push(addEdgeLines(rightForearm, forearmGeo, wireMat).edges);

    // Orbiting Defense Hex Shields (3 floating holographic bucklers)
    const shieldOrbit = new THREE.Group();
    shieldOrbit.position.set(0, 0.35, 0);
    guardian.add(shieldOrbit);

    const hexShieldGeo = trackGeo(new THREE.CylinderGeometry(0.32, 0.32, 0.03, 6));
    const shields: THREE.Mesh[] = [];
    for (let i = 0; i < 3; i++) {
      const ang = (i * Math.PI * 2) / 3;
      const shield = new THREE.Mesh(hexShieldGeo, holoMat);
      shield.position.set(Math.cos(ang) * 1.48, Math.sin(ang * 2) * 0.16, Math.sin(ang) * 1.48);
      shield.lookAt(0, shield.position.y, 0);
      shield.rotateX(Math.PI / 2);
      shieldOrbit.add(shield);
      disposables.push(addEdgeLines(shield, hexShieldGeo, wireMat).edges);
      shields.push(shield);
    }

    // Gyroscopic Orbital Energy Rings
    const gyro1Geo = trackGeo(new THREE.TorusGeometry(1.72, 0.014, 8, 64));
    const gyro1 = new THREE.Mesh(gyro1Geo, ringMat);
    gyro1.position.set(0, 0.42, 0);
    gyro1.rotation.set(Math.PI / 2.6, 0.25, 0);
    root.add(gyro1);

    const gyro2Geo = trackGeo(new THREE.TorusGeometry(1.92, 0.01, 8, 64));
    const gyro2 = new THREE.Mesh(gyro2Geo, ringMat);
    gyro2.position.set(0, 0.42, 0);
    gyro2.rotation.set(-Math.PI / 3.1, -0.3, 0);
    root.add(gyro2);

    // Orbital Particle Telemetry Field
    const particleCount = 110;
    const pPositions = new Float32Array(particleCount * 3);
    for (let i = 0; i < particleCount; i++) {
      const radius = 1.65 + (i % 5) * 0.28;
      const theta = (i * 2.39996) % (Math.PI * 2);
      const y = ((i % 11) - 5) * 0.26 + 0.35;
      pPositions[i * 3] = Math.cos(theta) * radius;
      pPositions[i * 3 + 1] = y;
      pPositions[i * 3 + 2] = Math.sin(theta) * radius;
    }
    const particleGeo = trackGeo(new THREE.BufferGeometry());
    particleGeo.setAttribute('position', new THREE.BufferAttribute(pPositions, 3));
    const particleMat = new THREE.PointsMaterial({
      color: glowColor.clone(),
      size: 0.045,
      transparent: true,
      opacity: 0.85,
    });
    disposables.push(particleMat);
    const particles = new THREE.Points(particleGeo, particleMat);
    root.add(particles);

    // Expanding Scan Shockwave Ring on Click
    const waveMat = new THREE.MeshBasicMaterial({
      color: glowColor.clone(),
      transparent: true,
      opacity: 0,
      side: THREE.DoubleSide,
    });
    disposables.push(waveMat);
    const waveGeo = trackGeo(new THREE.RingGeometry(0.45, 0.56, 36));
    const waveMesh = new THREE.Mesh(waveGeo, waveMat);
    waveMesh.rotation.x = -Math.PI / 2;
    waveMesh.position.y = -0.92;
    root.add(waveMesh);

    const syncSize = () => {
      const w = Math.max(el.clientWidth, 1);
      const h = Math.max(el.clientHeight, 1);
      camera.aspect = w / h;
      camera.updateProjectionMatrix();
      renderer.setSize(w, h, false);
    };
    syncSize();
    const ro = new ResizeObserver(syncSize);
    ro.observe(el);

    const onPointerMove = (e: PointerEvent) => {
      const rect = el.getBoundingClientRect();
      const nx = ((e.clientX - rect.left) / Math.max(rect.width, 1)) * 2 - 1;
      const ny = ((e.clientY - rect.top) / Math.max(rect.height, 1)) * 2 - 1;
      pointerRef.current = { x: nx, y: ny, hovering: true };
    };
    const onPointerLeave = () => {
      pointerRef.current.hovering = false;
    };
    const onClick = () => {
      pulseRef.current = 1.0;
    };

    el.addEventListener('pointermove', onPointerMove);
    el.addEventListener('pointerleave', onPointerLeave);
    el.addEventListener('click', onClick);

    const targetColor = new THREE.Color();
    const clock = new THREE.Clock();
    let rafId = 0;

    const renderFrame = () => {
      const elapsed = clock.getElapsedTime();
      const palette = LEVEL_PALETTE[threatRef.current];
      targetColor.setHex(palette.primary);

      // Smoothly transition all emissives & wireframes to current threat color
      glowColor.lerp(targetColor, 0.08);
      emissiveMat.color.copy(glowColor);
      emissiveMat.emissive.copy(glowColor);
      wireMat.color.copy(glowColor);
      holoMat.color.copy(glowColor);
      ringMat.color.copy(glowColor);
      particleMat.color.copy(glowColor);
      waveMat.color.copy(glowColor);
      coreLight.color.copy(glowColor);
      rimLight.color.copy(glowColor);

      const alertTempo =
        threatRef.current === 'CRITICAL'
          ? 2.2
          : threatRef.current === 'HIGH'
          ? 1.65
          : threatRef.current === 'MEDIUM'
          ? 1.25
          : 1.0;
      const ppsBoost = Math.min(ppsRef.current / 350, 0.65);

      if (!reducedMotion) {
        const t = elapsed * alertTempo;
        // Hover & breathe
        guardian.position.y = 0.22 + Math.sin(t * 1.6) * 0.07;
        coreMesh.rotation.y = t * 1.4;
        coreMesh.rotation.x = t * 0.9;
        const pulseScale = 1 + Math.sin(t * 3.2) * 0.1 + pulseRef.current * 0.28;
        coreMesh.scale.setScalar(pulseScale);
        coreLight.intensity = 2.6 + Math.sin(t * 3.2) * 0.8 + pulseRef.current * 3.2;

        // Subtle pointer-reactive turn
        const aimY = pointerRef.current.hovering ? pointerRef.current.x * 0.45 : Math.sin(elapsed * 0.45) * 0.22;
        const aimX = pointerRef.current.hovering ? pointerRef.current.y * 0.12 : 0.02;
        guardian.rotation.y += (aimY - guardian.rotation.y) * 0.08;
        guardian.rotation.x += (aimX - guardian.rotation.x) * 0.08;

        headGroup.rotation.y = aimY * 0.45;
        headGroup.rotation.x = Math.sin(t * 1.1) * 0.04;
        halo.rotation.z = elapsed * 0.7;

        leftArm.position.y = 0.52 + Math.sin(t * 1.6 + 0.8) * 0.035;
        rightArm.position.y = 0.52 + Math.sin(t * 1.6 + 0.8) * 0.035;

        shieldOrbit.rotation.y = elapsed * (0.55 + ppsBoost) * alertTempo;
        shields.forEach((s, idx) => {
          s.position.y = Math.sin(t * 1.8 + idx * 2.1) * 0.14;
        });

        outerReticle.rotation.z = elapsed * 0.35;
        innerReticle.rotation.z = -elapsed * 0.65;
        gyro1.rotation.z = elapsed * 0.48 * alertTempo;
        gyro2.rotation.z = -elapsed * 0.36 * alertTempo;
        particles.rotation.y = elapsed * (0.18 + ppsBoost * 0.25);

        if (pulseRef.current > 0.01) {
          pulseRef.current *= 0.92;
          const progress = 1 - pulseRef.current;
          waveMesh.scale.setScalar(1 + progress * 3.4);
          waveMat.opacity = pulseRef.current * 0.8;
        } else {
          waveMat.opacity = 0;
        }
      }

      renderer.render(scene, camera);
      if (!reducedMotion) {
        rafId = window.requestAnimationFrame(renderFrame);
      }
    };

    renderFrame();

    return () => {
      window.cancelAnimationFrame(rafId);
      ro.disconnect();
      el.removeEventListener('pointermove', onPointerMove);
      el.removeEventListener('pointerleave', onPointerLeave);
      el.removeEventListener('click', onClick);
      disposables.forEach((d) => d.dispose());
      renderer.dispose();
    };
  }, [reducedMotion]);

  const meta = LEVEL_PALETTE[threatLevel];

  return (
    <div className="relative w-full h-[300px] sm:h-[330px] rounded-xl overflow-hidden bg-[radial-gradient(ellipse_at_center,rgba(56,189,248,0.12)_0%,rgba(10,14,23,0.92)_72%)] border border-[var(--color-border-soft)] select-none">
      {webglError ? (
        <div className="w-full h-full flex flex-col items-center justify-center gap-2 text-center px-4">
          <ShieldCheck size={48} style={{ color: meta.css }} />
          <p className="text-sm font-semibold">{meta.label}</p>
          <p className="text-xs text-[var(--color-text-muted)]">3D WebGL unavailable on this browser context</p>
        </div>
      ) : (
        <div
          ref={mountRef}
          className="w-full h-full cursor-pointer"
          title="Move cursor to tilt Cyber Guardian · Click to trigger RF scan pulse"
        />
      )}

      {/* Top HUD Bar */}
      <div className="pointer-events-none absolute top-3 left-3 right-3 flex items-center justify-between gap-2">
        <div className="inline-flex items-center gap-2 px-2.5 py-1 rounded-full bg-black/55 backdrop-blur-md border border-white/10">
          <span
            className="w-2 h-2 rounded-full animate-pulse"
            style={{ backgroundColor: meta.css }}
          />
          <span className="text-[10px] data-mono font-semibold tracking-wider text-white">
            CYBER SENTINEL · {meta.label}
          </span>
        </div>
        <span className="text-[10px] data-mono px-2 py-1 rounded-full bg-black/55 backdrop-blur-md border border-white/10 text-slate-300">
          {containmentMode === 'enforce' ? 'ENFORCE' : 'DRY-RUN'}
        </span>
      </div>

      {/* Bottom HUD Strip */}
      <div className="pointer-events-none absolute bottom-3 left-3 right-3 flex items-center justify-between gap-2 text-[10px] data-mono text-slate-300">
        <div className="flex items-center gap-2 px-2.5 py-1 rounded-lg bg-black/55 backdrop-blur-md border border-white/10">
          <span>{packetsPerSecond} pkt/s</span>
          <span className="opacity-40">|</span>
          <span>{activeAlerts} active alerts</span>
          <span className="opacity-40">|</span>
          <span>{activeQuarantines} quarantined</span>
        </div>
        <span className="hidden sm:inline px-2 py-1 rounded-lg bg-black/55 backdrop-blur-md border border-white/10 text-slate-400">
          Click 3D Sentinel to Pulse Scan
        </span>
      </div>
    </div>
  );
}
