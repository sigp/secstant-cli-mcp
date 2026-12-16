interface MotionCell {
  glyph: string;
  heat: number;
}

type Motion = (canvas: Canvas, seconds: number) => void;

export const MOTION_CELLS = 6;
const DOTS_WIDE = MOTION_CELLS * 2;
const DOTS_HIGH = 4;
const BRAILLE = 0x2800;
const DOT_BITS = [
  [0x01, 0x02, 0x04, 0x40],
  [0x08, 0x10, 0x20, 0x80],
];

class Canvas {
  private readonly bits = new Array<number>(MOTION_CELLS).fill(0);
  private readonly heat = new Array<number>(MOTION_CELLS).fill(0);

  dot(x: number, y: number, heat: number): void {
    const column = Math.round(x);
    const row = Math.round(y);
    if (column < 0 || column >= DOTS_WIDE || row < 0 || row >= DOTS_HIGH) return;
    const cell = column >> 1;
    this.bits[cell] |= DOT_BITS[column & 1][row];
    this.heat[cell] = Math.max(this.heat[cell], heat);
  }

  cells(): MotionCell[] {
    return this.bits.map((bits, index) => ({ glyph: bits ? String.fromCharCode(BRAILLE + bits) : " ", heat: this.heat[index] }));
  }
}

export function clamp(value: number): number {
  return Math.max(0, Math.min(1, value));
}

export function smooth(value: number): number {
  const clamped = clamp(value);
  return clamped * clamped * (3 - 2 * clamped);
}

function noise(seed: number): number {
  const value = Math.sin(seed * 12.9898) * 43758.5453;
  return value - Math.floor(value);
}

const WAVE_SECONDS = 1.5;
const WAVE_ANTINODES = 3;

const wave: Motion = (canvas, seconds) => {
  const swing = Math.cos((2 * Math.PI * seconds) / WAVE_SECONDS);
  for (let x = 0; x < DOTS_WIDE; x += 0.25) {
    const shape = Math.sin((WAVE_ANTINODES * Math.PI * x) / (DOTS_WIDE - 1));
    canvas.dot(x, (DOTS_HIGH - 1) / 2 - 1.5 * shape * swing, 0.35 + 0.65 * Math.abs(shape * swing));
  }
};

const BOUNCE_HEIGHTS = [3, 2.1, 1.4, 0.8];
const BOUNCE_FIRST_SECONDS = 0.62;
const BOUNCE_REST_SECONDS = 0.3;
const BOUNCE_TRAIL_SECONDS = 0.22;
const BOUNCE_SECONDS = BOUNCE_HEIGHTS.map((height) => BOUNCE_FIRST_SECONDS * Math.sqrt(height / BOUNCE_HEIGHTS[0]));
const BOUNCE_FLIGHT_SECONDS = BOUNCE_SECONDS.reduce((sum, duration) => sum + duration, 0);

function bounced(canvas: Canvas, time: number, heat: number): void {
  if (time < 0 || time > BOUNCE_FLIGHT_SECONDS) return;
  let start = 0;
  for (let index = 0; index < BOUNCE_SECONDS.length; index += 1) {
    const duration = BOUNCE_SECONDS[index];
    if (time <= start + duration) {
      const along = (time - start) / duration;
      canvas.dot((time / BOUNCE_FLIGHT_SECONDS) * (DOTS_WIDE - 1), DOTS_HIGH - 1 - BOUNCE_HEIGHTS[index] * 4 * along * (1 - along), heat);
      return;
    }
    start += duration;
  }
}

const bounce: Motion = (canvas, seconds) => {
  const time = seconds % (BOUNCE_FLIGHT_SECONDS + BOUNCE_REST_SECONDS);
  for (let age = BOUNCE_TRAIL_SECONDS; age > 0; age -= 0.012) bounced(canvas, time - age, 0.45 * (1 - age / BOUNCE_TRAIL_SECONDS));
  bounced(canvas, Math.min(time, BOUNCE_FLIGHT_SECONDS), 1);
};

const ORBIT_SECONDS = 2.8;
const ORBIT_AXIS = 5;
const ORBIT_ECCENTRICITY = 0.5;
const ORBIT_MINOR = ORBIT_AXIS * Math.sqrt(1 - ORBIT_ECCENTRICITY ** 2);
const ORBIT_TILT = 0.33;
const ORBIT_SUN = 8.5;
const ORBIT_SUN_DOTS = [
  [ORBIT_SUN - 0.5, 1],
  [ORBIT_SUN - 0.5, 2],
  [ORBIT_SUN + 0.5, 1],
  [ORBIT_SUN + 0.5, 2],
];
const ORBIT_TRAIL_SECONDS = 0.45;

function orbited(canvas: Canvas, time: number, near: number, far: number): void {
  const mean = (2 * Math.PI * time) / ORBIT_SECONDS;
  let anomaly = mean;
  for (let step = 0; step < 6; step += 1) {
    anomaly -= (anomaly - ORBIT_ECCENTRICITY * Math.sin(anomaly) - mean) / (1 - ORBIT_ECCENTRICITY * Math.cos(anomaly));
  }
  const across = ORBIT_MINOR * Math.sin(anomaly);
  canvas.dot(ORBIT_SUN + ORBIT_AXIS * (Math.cos(anomaly) - ORBIT_ECCENTRICITY), (DOTS_HIGH - 1) / 2 - across * ORBIT_TILT, across > 0 ? far : near);
}

const orbit: Motion = (canvas, seconds) => {
  for (const [x, y] of ORBIT_SUN_DOTS) canvas.dot(x, y, 0.7);
  for (let age = ORBIT_TRAIL_SECONDS; age > 0; age -= 0.012) {
    const glow = 0.4 * (1 - age / ORBIT_TRAIL_SECONDS);
    orbited(canvas, seconds - age, glow, glow);
  }
  orbited(canvas, seconds, 1, 0.8);
};

const HELIX_TURN_SECONDS = 0.7;
const HELIX_DOTS_PER_SECOND = 6;
const HELIX_TRAIL_SECONDS = 0.9;
const HELIX_SPAN = DOTS_WIDE + 2;
const HELIX_BEHIND = 0.55;

const helix: Motion = (canvas, seconds) => {
  for (let age = Math.min(HELIX_TRAIL_SECONDS, seconds); age >= 0; age -= 0.01) {
    const time = seconds - age;
    const phase = (2 * Math.PI * time) / HELIX_TURN_SECONDS;
    const glow = (1 - age / HELIX_TRAIL_SECONDS) ** 1.5 * (Math.sin(phase) > 0 ? 1 : HELIX_BEHIND);
    canvas.dot((HELIX_DOTS_PER_SECOND * time) % HELIX_SPAN, ((DOTS_HIGH - 1) / 2) * (1 - Math.cos(phase)), glow);
  }
};

const SPRING_SECONDS = 1.3;
const SPRING_TEETH = 3;
const SPRING_REST = 7.5;
const SPRING_SWING = 2.5;

const spring: Motion = (canvas, seconds) => {
  const mass = SPRING_REST + SPRING_SWING * Math.sin((2 * Math.PI * seconds) / SPRING_SECONDS);
  const block = Math.round(mass);
  for (let x = 1; x < block; x += 1) {
    const along = ((x - 1) / (mass - 1)) * SPRING_TEETH;
    canvas.dot(x, (DOTS_HIGH - 1) * Math.abs(2 * (along - Math.floor(along + 0.5))), 0.55);
  }
  for (let y = 0; y < DOTS_HIGH; y += 1) {
    canvas.dot(0, y, 0.35);
    canvas.dot(block, y, 1);
    canvas.dot(block + 1, y, 1);
  }
};

const GAS_EXPAND_SECONDS = 3.4;
const GAS_COMPRESS_SECONDS = 0.7;
const GAS_RELAX_SECONDS = 0.9;
const GAS_CHAMBER = 3;
const GAS_JITTER = 0.9;
const GAS = Array.from({ length: 10 }, (_, particle) => ({
  fromX: particle % GAS_CHAMBER,
  fromY: Math.floor(particle / GAS_CHAMBER),
  toX: noise(particle + 1) * (DOTS_WIDE - 1),
  toY: noise(particle + 31) * (DOTS_HIGH - 1),
  rateX: 2 + 3 * noise(particle + 61),
  rateY: 2 + 3 * noise(particle + 91),
}));

const diffusion: Motion = (canvas, seconds) => {
  const time = seconds % (GAS_EXPAND_SECONDS + GAS_COMPRESS_SECONDS);
  const relaxed = 1 - Math.exp(-Math.min(time, GAS_EXPAND_SECONDS) / GAS_RELAX_SECONDS);
  const pushed = smooth((time - GAS_EXPAND_SECONDS) / GAS_COMPRESS_SECONDS);
  const spread = relaxed * (1 - pushed);
  if (time > GAS_EXPAND_SECONDS) {
    const piston = GAS_CHAMBER + (DOTS_WIDE - 1 - GAS_CHAMBER) * (1 - pushed);
    for (let y = 0; y < DOTS_HIGH; y += 1) canvas.dot(piston, y, 0.3);
  }
  for (let particle = 0; particle < GAS.length; particle += 1) {
    const { fromX, fromY, toX, toY, rateX, rateY } = GAS[particle];
    const x = fromX + (toX - fromX) * spread + Math.sin(seconds * rateX + particle) * GAS_JITTER * spread;
    const y = fromY + (toY - fromY) * spread + Math.cos(seconds * rateY + particle * 2) * GAS_JITTER * spread;
    canvas.dot(Math.max(0, Math.min(DOTS_WIDE - 1, x)), Math.max(0, Math.min(DOTS_HIGH - 1, y)), 1 - 0.55 * spread);
  }
};

const HEAT_RELAX_SECONDS = 3;
const HEAT_RESET_SECONDS = 0.5;
const HEAT_DIFFUSIVITY = 0.06;
const HEAT_MODES = [1, 3, 5, 7, 9].map((mode) => ({
  turns: mode * Math.PI,
  weight: (2 / (mode * Math.PI)) * Math.sin((mode * Math.PI) / 2),
  decay: (mode * Math.PI) ** 2 * HEAT_DIFFUSIVITY,
}));

const heat: Motion = (canvas, seconds) => {
  const time = seconds % (HEAT_RELAX_SECONDS + HEAT_RESET_SECONDS);
  const reset = smooth((time - HEAT_RELAX_SECONDS) / HEAT_RESET_SECONDS);
  const relaxing = Math.min(time, HEAT_RELAX_SECONDS);
  const strengths = HEAT_MODES.map(({ weight, decay }) => weight * Math.exp(-decay * relaxing));
  for (let x = 0; x < DOTS_WIDE; x += 1) {
    const along = (x + 0.5) / DOTS_WIDE;
    let settled = 0.5;
    for (let mode = 0; mode < HEAT_MODES.length; mode += 1) settled += strengths[mode] * Math.cos(HEAT_MODES[mode].turns * along);
    const temperature = clamp(settled + ((along < 0.5 ? 1 : 0) - settled) * reset);
    for (let level = 0; level < Math.round(temperature * DOTS_HIGH); level += 1) canvas.dot(x, DOTS_HIGH - 1 - level, 0.2 + 0.8 * temperature);
  }
};

const CRADLE_SECONDS = 1.3;
const CRADLE_BALLS = [3, 5, 7];
const CRADLE_BALL_DOTS = [
  [0, 0],
  [1, 0],
  [0, 1],
  [1, 1],
];
const CRADLE_SWING = 3;
const CRADLE_LIFT = 2;

const cradle: Motion = (canvas, seconds) => {
  const swing = Math.cos((2 * Math.PI * seconds) / CRADLE_SECONDS);
  for (let index = 0; index < CRADLE_BALLS.length; index += 1) {
    const swinging = (index === 0 && swing < 0) || (index === CRADLE_BALLS.length - 1 && swing > 0);
    const x = Math.round(CRADLE_BALLS[index] + (swinging ? CRADLE_SWING * swing : 0));
    const y = Math.round(DOTS_HIGH - 2 - (swinging ? CRADLE_LIFT * swing * swing : 0));
    for (const [dx, dy] of CRADLE_BALL_DOTS) canvas.dot(x + dx, y + dy, swinging ? 1 : 0.6);
  }
};

const STEP_SWEEP_SECONDS = 1.7;
const STEP_HOLD_SECONDS = 0.6;
const STEP_DAMPING = 0.22;
const STEP_RINGS = 2.4;
const STEP_DAMPED = 2 * Math.PI * STEP_RINGS;
const STEP_NATURAL = STEP_DAMPED / Math.sqrt(1 - STEP_DAMPING ** 2);
const STEP_SKEW = STEP_DAMPING / Math.sqrt(1 - STEP_DAMPING ** 2);

const step: Motion = (canvas, seconds) => {
  const time = seconds % (STEP_SWEEP_SECONDS + STEP_HOLD_SECONDS);
  const pen = Math.min(1, time / STEP_SWEEP_SECONDS) * (DOTS_WIDE - 1);
  for (let x = 0; x < DOTS_WIDE; x += 2) canvas.dot(x, 1, 0.15);
  for (let x = 0; x <= pen; x += 0.2) {
    const along = x / (DOTS_WIDE - 1);
    const level = 1 - Math.exp(-STEP_DAMPING * STEP_NATURAL * along) * (Math.cos(STEP_DAMPED * along) + STEP_SKEW * Math.sin(STEP_DAMPED * along));
    canvas.dot(x, DOTS_HIGH - 1 - 2 * level, x > pen - 1 && time < STEP_SWEEP_SECONDS ? 1 : 0.6);
  }
};

const PULSE_BITS = [1, 0, 1, 1, 0, 0, 1, 0, 1, 0, 0, 1, 1, 1, 0, 1, 0];
const PULSE_BIT_DOTS = 3;
const PULSE_DOTS_PER_SECOND = 7;

function pulseBit(dot: number): number {
  const index = Math.floor(dot / PULSE_BIT_DOTS) % PULSE_BITS.length;
  return PULSE_BITS[index < 0 ? index + PULSE_BITS.length : index];
}

const pulse: Motion = (canvas, seconds) => {
  const scrolled = Math.floor(PULSE_DOTS_PER_SECOND * seconds);
  for (let x = 0; x < DOTS_WIDE; x += 1) {
    const level = pulseBit(x + scrolled);
    const glow = 0.4 + (0.6 * x) / (DOTS_WIDE - 1);
    if (level !== pulseBit(x + scrolled - 1)) for (let y = 0; y < DOTS_HIGH; y += 1) canvas.dot(x, y, glow);
    else canvas.dot(x, level ? 0 : DOTS_HIGH - 1, glow);
  }
};

const MOTIONS = [wave, bounce, orbit, helix, spring, diffusion, heat, cradle, step, pulse];
const MOTION = MOTIONS[Math.floor(Math.random() * MOTIONS.length)];

export function motionCells(seconds: number): MotionCell[] {
  const canvas = new Canvas();
  MOTION(canvas, seconds);
  return canvas.cells();
}
