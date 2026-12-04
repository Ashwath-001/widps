import { useEffect, useRef, useState, type MutableRefObject } from 'react';
import * as THREE from 'three';

export interface RfSpectrumSceneProps {
  scrollProgressRef: MutableRefObject<number>;
  pulseSignal: number;
  threatMode: 'shield' | 'deauth' | 'ml' | 'honeypot';
  theme: 'dark' | 'light';
  reducedMotion: boolean;
}

interface OrbitNode {
  mesh: THREE.Mesh;
  ringIndex: number;
  angle: number;
  speed: number;
  radius: number;
  yOffset: number;
  kind: 'ap' | 'client' | 'warning' | 'attacker';
}

interface Shockwave {
  mesh: THREE.Mesh<THREE.RingGeometry, THREE.MeshBasicMaterial>;
  age: number;
  maxAge: number;
  maxScale: number;
}

const MODE_COLORS: Record<RfSpectrumSceneProps['threatMode'], number> = {
  shield: 0x38bdf8,
  deauth: 0xf85149,
  ml: 0x58a6ff,
  honeypot: 0xd29922,
};

export default function RfSpectrumScene({
  scrollProgressRef,
  pulseSignal,
  threatMode,
  theme,
  reducedMotion,
}: RfSpectrumSceneProps) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const [webglFailed, setWebglFailed] = useState(false);

  const threatModeRef = useRef(threatMode);
  threatModeRef.current = threatMode;

  const themeRef = useRef(theme);
  themeRef.current = theme;

  const pulseQueueRef = useRef(0);
  const lastPulseSignalRef = useRef(pulseSignal);
  if (pulseSignal !== lastPulseSignalRef.current) {
    lastPulseSignalRef.current = pulseSignal;
    pulseQueueRef.current += 1;
  }

  useEffect(() => {
    const container = containerRef.current;
    if (!container) return;

    let renderer: THREE.WebGLRenderer;
    try {
      renderer = new THREE.WebGLRenderer({
        antialias: window.innerWidth >= 768,
        alpha: true,
        powerPreference: 'high-performance',
      });
    } catch {
      setWebglFailed(true);
      return;
    }

    const isMobile = window.innerWidth < 768;
    const dprCap = isMobile ? 1.5 : 2;
    renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, dprCap));
    renderer.setSize(container.clientWidth, container.clientHeight);
    renderer.setClearColor(0x000000, 0);
    container.appendChild(renderer.domElement);

    const scene = new THREE.Scene();
    const camera = new THREE.PerspectiveCamera(
      isMobile ? 54 : 46,
      container.clientWidth / Math.max(1, container.clientHeight),
      0.1,
      100
    );
    camera.position.set(0, 0.35, isMobile ? 8.2 : 6.9);

    const rootGroup = new THREE.Group();
    scene.add(rootGroup);

    // 1. Cyber-Shield Dual Geodesic Core
    const detail = isMobile ? 1 : 2;
    const outerShieldGeo = new THREE.IcosahedronGeometry(1.55, detail);
    const outerWireGeo = new THREE.WireframeGeometry(outerShieldGeo);
    const outerWireMat = new THREE.LineBasicMaterial({
      color: 0x38bdf8,
      transparent: true,
      opacity: 0.36,
    });
    const outerShield = new THREE.LineSegments(outerWireGeo, outerWireMat);
    rootGroup.add(outerShield);

    const innerShieldGeo = new THREE.IcosahedronGeometry(1.06, 1);
    const innerShieldMat = new THREE.MeshBasicMaterial({
      color: 0x1f6beb,
      wireframe: true,
      transparent: true,
      opacity: 0.48,
    });
    const innerShield = new THREE.Mesh(innerShieldGeo, innerShieldMat);
    rootGroup.add(innerShield);

    const coreGlowGeo = new THREE.SphereGeometry(0.58, isMobile ? 16 : 28, isMobile ? 16 : 28);
    const coreGlowMat = new THREE.MeshBasicMaterial({
      color: 0x38bdf8,
      transparent: true,
      opacity: 0.14,
    });
    const coreGlow = new THREE.Mesh(coreGlowGeo, coreGlowMat);
    rootGroup.add(coreGlow);

    // 2. 802.11 RF Spectrum Channel Rings (2.4 GHz Channels 1, 6, 11)
    const ringConfigs = [
      { radius: 2.35, tube: 0.012, tiltX: Math.PI * 0.38, tiltY: 0.25, color: 0x38bdf8, opacity: 0.34 },
      { radius: 2.95, tube: 0.01, tiltX: -Math.PI * 0.31, tiltY: -0.45, color: 0x3fb950, opacity: 0.26 },
      { radius: 3.45, tube: 0.01, tiltX: Math.PI * 0.16, tiltY: 0.72, color: 0x58a6ff, opacity: 0.22 },
    ];
    const rings: THREE.Mesh<THREE.TorusGeometry, THREE.MeshBasicMaterial>[] = [];
    const ringGroups: THREE.Group[] = [];

    ringConfigs.forEach((cfg) => {
      const grp = new THREE.Group();
      grp.rotation.set(cfg.tiltX, cfg.tiltY, 0);
      const geo = new THREE.TorusGeometry(cfg.radius, cfg.tube, 8, isMobile ? 64 : 108);
      const mat = new THREE.MeshBasicMaterial({
        color: cfg.color,
        transparent: true,
        opacity: cfg.opacity,
      });
      const mesh = new THREE.Mesh(geo, mat);
      grp.add(mesh);
      rootGroup.add(grp);
      rings.push(mesh);
      ringGroups.push(grp);
    });

    // 3. Orbiting AP, Client, Warning & Attacker Nodes
    const nodeGeo = new THREE.SphereGeometry(0.068, 12, 12);
    const orbitNodes: OrbitNode[] = [];
    const nodeSpecs: Array<{
      ringIndex: number;
      kind: OrbitNode['kind'];
      color: number;
      speed: number;
      radius: number;
      yOffset: number;
    }> = [
      { ringIndex: 0, kind: 'ap', color: 0x38bdf8, speed: 0.32, radius: 2.35, yOffset: 0 },
      { ringIndex: 0, kind: 'client', color: 0x3fb950, speed: 0.44, radius: 2.35, yOffset: 0.08 },
      { ringIndex: 0, kind: 'ap', color: 0x38bdf8, speed: 0.28, radius: 2.35, yOffset: -0.05 },
      { ringIndex: 1, kind: 'client', color: 0x3fb950, speed: -0.35, radius: 2.95, yOffset: 0 },
      { ringIndex: 1, kind: 'warning', color: 0xd29922, speed: -0.48, radius: 2.95, yOffset: 0.1 },
      { ringIndex: 1, kind: 'client', color: 0x3fb950, speed: -0.27, radius: 2.95, yOffset: -0.08 },
      { ringIndex: 2, kind: 'attacker', color: 0xf85149, speed: 0.56, radius: 3.45, yOffset: 0 },
      { ringIndex: 2, kind: 'ap', color: 0x58a6ff, speed: 0.24, radius: 3.45, yOffset: 0.06 },
      { ringIndex: 2, kind: 'warning', color: 0xd29922, speed: 0.38, radius: 3.45, yOffset: -0.06 },
    ];

    const activeNodeSpecs = isMobile ? nodeSpecs.slice(0, 6) : nodeSpecs;
    activeNodeSpecs.forEach((spec, idx) => {
      const mat = new THREE.MeshBasicMaterial({ color: spec.color });
      const mesh = new THREE.Mesh(nodeGeo, mat);
      const angle = (idx / activeNodeSpecs.length) * Math.PI * 2;
      mesh.position.set(Math.cos(angle) * spec.radius, Math.sin(angle) * spec.radius, spec.yOffset);
      ringGroups[spec.ringIndex].add(mesh);
      orbitNodes.push({
        mesh,
        ringIndex: spec.ringIndex,
        angle,
        speed: spec.speed,
        radius: spec.radius,
        yOffset: spec.yOffset,
        kind: spec.kind,
      });
    });

    // Dynamic radial telemetry beams connecting nodes to core
    const beamPositions = new Float32Array(activeNodeSpecs.length * 6);
    const beamGeo = new THREE.BufferGeometry();
    beamGeo.setAttribute('position', new THREE.BufferAttribute(beamPositions, 3));
    const beamMat = new THREE.LineBasicMaterial({
      color: 0x38bdf8,
      transparent: true,
      opacity: 0.24,
    });
    const beams = new THREE.LineSegments(beamGeo, beamMat);
    rootGroup.add(beams);

    // 4. Ambient RF Packet Particle Cloud
    const particleCount = isMobile ? 140 : 360;
    const particlePositions = new Float32Array(particleCount * 3);
    for (let i = 0; i < particleCount; i++) {
      const r = 2.6 + Math.random() * 4.8;
      const theta = Math.random() * Math.PI * 2;
      const phi = Math.acos(2 * Math.random() - 1);
      particlePositions[i * 3] = r * Math.sin(phi) * Math.cos(theta);
      particlePositions[i * 3 + 1] = r * Math.sin(phi) * Math.sin(theta);
      particlePositions[i * 3 + 2] = r * Math.cos(phi);
    }
    const particleGeo = new THREE.BufferGeometry();
    particleGeo.setAttribute('position', new THREE.BufferAttribute(particlePositions, 3));
    const particleMat = new THREE.PointsMaterial({
      color: 0x58a6ff,
      size: isMobile ? 0.045 : 0.036,
      transparent: true,
      opacity: 0.45,
    });
    const particles = new THREE.Points(particleGeo, particleMat);
    rootGroup.add(particles);

    // 5. Threat Shockwaves
    const shockwaves: Shockwave[] = [];
    const spawnShockwave = (colorHex: number) => {
      const geo = new THREE.RingGeometry(0.85, 0.93, isMobile ? 36 : 64);
      const mat = new THREE.MeshBasicMaterial({
        color: colorHex,
        side: THREE.DoubleSide,
        transparent: true,
        opacity: 0.72,
      });
      const mesh = new THREE.Mesh(geo, mat);
      mesh.rotation.set(
        (Math.random() - 0.5) * 0.6,
        (Math.random() - 0.5) * 0.6,
        0
      );
      rootGroup.add(mesh);
      shockwaves.push({
        mesh,
        age: 0,
        maxAge: 1.8,
        maxScale: isMobile ? 3.8 : 4.6,
      });
    };

    // Pointer parallax state
    const pointer = { x: 0, y: 0, targetX: 0, targetY: 0 };
    const onPointerMove = (e: PointerEvent) => {
      const nx = (e.clientX / Math.max(1, window.innerWidth)) * 2 - 1;
      const ny = (e.clientY / Math.max(1, window.innerHeight)) * 2 - 1;
      pointer.targetX = nx;
      pointer.targetY = ny;
    };
    window.addEventListener('pointermove', onPointerMove, { passive: true });

    const onResize = () => {
      if (!container) return;
      const w = container.clientWidth;
      const h = Math.max(1, container.clientHeight);
      camera.aspect = w / h;
      camera.updateProjectionMatrix();
      renderer.setSize(w, h);
    };
    window.addEventListener('resize', onResize);

    const tempWorld = new THREE.Vector3();
    const targetColor = new THREE.Color(0x38bdf8);
    let rafId = 0;
    let lastTime = performance.now();
    let autoPulseTimer = 0;

    const renderFrame = (now: number) => {
      const dt = Math.min(0.05, (now - lastTime) / 1000);
      lastTime = now;

      const progress = Math.max(0, Math.min(1, scrollProgressRef.current));
      const mode = threatModeRef.current;
      const isLight = themeRef.current === 'light';

      // Spawn queued shockwaves
      while (pulseQueueRef.current > 0) {
        pulseQueueRef.current -= 1;
        spawnShockwave(mode === 'deauth' ? 0xf85149 : MODE_COLORS[mode]);
      }

      // Gentle periodic threat pulse
      if (!reducedMotion) {
        autoPulseTimer += dt;
        if (autoPulseTimer > 4.2) {
          autoPulseTimer = 0;
          spawnShockwave(MODE_COLORS[mode]);
        }
      }

      // Damped pointer parallax
      pointer.x += (pointer.targetX - pointer.x) * Math.min(1, dt * 4.5);
      pointer.y += (pointer.targetY - pointer.y) * Math.min(1, dt * 4.5);

      // Scroll-driven choreography (morph position, tilt, scale across sections)
      const scrollAngle = progress * Math.PI * 1.45;
      const lateralShift = isMobile ? 0 : Math.cos(progress * Math.PI * 1.15) * 1.55;
      rootGroup.position.x += (lateralShift + pointer.x * 0.35 - rootGroup.position.x) * Math.min(1, dt * 4);
      rootGroup.position.y += (-pointer.y * 0.25 + (progress - 0.5) * 0.3 - rootGroup.position.y) * Math.min(1, dt * 4);

      const shieldScale = 1 + Math.sin(progress * Math.PI) * 0.16;
      outerShield.scale.setScalar(shieldScale);
      innerShield.scale.setScalar(1 + Math.cos(progress * Math.PI * 2) * 0.08);

      if (!reducedMotion) {
        outerShield.rotation.y += dt * (0.18 + progress * 0.18);
        outerShield.rotation.x = 0.2 + pointer.y * 0.2 + scrollAngle * 0.22;
        innerShield.rotation.y -= dt * 0.34;
        innerShield.rotation.z += dt * 0.16;
        particles.rotation.y += dt * 0.04;
        particles.rotation.x = progress * 0.35;
      } else {
        outerShield.rotation.y = scrollAngle;
      }

      // Color morph by active chapter mode
      targetColor.setHex(MODE_COLORS[mode]);
      outerWireMat.color.lerp(targetColor, Math.min(1, dt * 3.5));
      coreGlowMat.color.lerp(targetColor, Math.min(1, dt * 3.5));
      outerWireMat.opacity = isLight ? 0.45 : 0.36;
      innerShieldMat.opacity = isLight ? 0.42 : 0.48;
      particleMat.opacity = isLight ? 0.36 : 0.45;

      // Update ring tilts slightly with scroll
      ringGroups.forEach((grp, idx) => {
        const base = ringConfigs[idx];
        grp.rotation.z = scrollAngle * (idx % 2 === 0 ? 0.35 : -0.28);
        grp.rotation.x = base.tiltX + Math.sin(progress * Math.PI + idx) * 0.18;
      });

      // Update orbiting nodes & beams
      const posAttr = beamGeo.getAttribute('position') as THREE.BufferAttribute;
      orbitNodes.forEach((node, idx) => {
        if (!reducedMotion) {
          node.angle += dt * node.speed * (1 + progress * 0.5);
        }
        node.mesh.position.set(
          Math.cos(node.angle) * node.radius,
          Math.sin(node.angle) * node.radius,
          node.yOffset
        );
        node.mesh.updateMatrixWorld();
        tempWorld.setFromMatrixPosition(node.mesh.matrixWorld);
        rootGroup.worldToLocal(tempWorld);

        posAttr.setXYZ(idx * 2, 0, 0, 0);
        posAttr.setXYZ(idx * 2 + 1, tempWorld.x, tempWorld.y, tempWorld.z);
      });
      posAttr.needsUpdate = true;

      // Update expanding shockwaves
      for (let i = shockwaves.length - 1; i >= 0; i--) {
        const sw = shockwaves[i];
        sw.age += dt;
        const t = sw.age / sw.maxAge;
        if (t >= 1) {
          rootGroup.remove(sw.mesh);
          sw.mesh.geometry.dispose();
          sw.mesh.material.dispose();
          shockwaves.splice(i, 1);
        } else {
          const eased = 1 - Math.pow(1 - t, 3);
          const s = 1 + eased * (sw.maxScale - 1);
          sw.mesh.scale.setScalar(s);
          sw.mesh.material.opacity = (1 - t) * 0.65;
        }
      }

      renderer.render(scene, camera);

      if (!reducedMotion && !document.hidden) {
        rafId = requestAnimationFrame(renderFrame);
      }
    };

    const onVisibilityChange = () => {
      if (document.hidden) {
        cancelAnimationFrame(rafId);
      } else if (!reducedMotion) {
        lastTime = performance.now();
        rafId = requestAnimationFrame(renderFrame);
      }
    };
    document.addEventListener('visibilitychange', onVisibilityChange);

    // Initial render + loop
    if (reducedMotion) {
      renderFrame(performance.now());
    } else {
      rafId = requestAnimationFrame(renderFrame);
    }

    return () => {
      cancelAnimationFrame(rafId);
      document.removeEventListener('visibilitychange', onVisibilityChange);
      window.removeEventListener('pointermove', onPointerMove);
      window.removeEventListener('resize', onResize);

      shockwaves.forEach((sw) => {
        sw.mesh.geometry.dispose();
        sw.mesh.material.dispose();
      });
      outerShieldGeo.dispose();
      outerWireGeo.dispose();
      outerWireMat.dispose();
      innerShieldGeo.dispose();
      innerShieldMat.dispose();
      coreGlowGeo.dispose();
      coreGlowMat.dispose();
      rings.forEach((r) => {
        r.geometry.dispose();
        r.material.dispose();
      });
      nodeGeo.dispose();
      orbitNodes.forEach((n) => (n.mesh.material as THREE.Material).dispose());
      beamGeo.dispose();
      beamMat.dispose();
      particleGeo.dispose();
      particleMat.dispose();
      renderer.dispose();
      if (renderer.domElement.parentNode === container) {
        container.removeChild(renderer.domElement);
      }
    };
  }, [reducedMotion, scrollProgressRef]);

  if (webglFailed) {
    return (
      <div className="absolute inset-0 flex items-center justify-center pointer-events-none opacity-60">
        <div className="w-[340px] h-[340px] sm:w-[480px] sm:h-[480px] rounded-full border border-sky-400/25 relative">
          <div className="absolute inset-6 rounded-full border border-emerald-400/20" />
          <div className="absolute inset-16 rounded-full border border-sky-400/30" />
          <div className="absolute inset-0 rounded-full bg-gradient-to-tr from-sky-500/10 via-transparent to-transparent animate-radar-sweep" />
        </div>
      </div>
    );
  }

  return <div ref={containerRef} className="w-full h-full pointer-events-none" aria-hidden="true" />;
}
