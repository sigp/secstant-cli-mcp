import { spawn } from "node:child_process";
import { readFileSync } from "node:fs";
import { MOTION_CELLS, clamp, motionCells, smooth } from "./motion";

interface Column<T> {
  header: string;
  value: (row: T) => string | number | boolean | null | undefined;
  maxWidth?: number;
}

type Launcher = [command: string, args: string[]];

const CONTROL_CHARACTERS = /[\u0000-\u0008\u000b-\u001f\u007f-\u009f]/g;

export function printable(text: string): string {
  return text.replace(CONTROL_CHARACTERS, "");
}

function cell(value: string | number | boolean | null | undefined): string {
  if (value === null || value === undefined) return "-";
  return String(value).replace(/\s+/g, " ");
}

function visibleWidth(text: string): number {
  return Bun.stringWidth(text);
}

function truncate(text: string, width: number): string {
  return visibleWidth(text) > width ? Bun.sliceAnsi(text, 0, width, "…") : text;
}

export function renderTable<T>(rows: readonly T[], columns: readonly Column<T>[]): string {
  if (rows.length === 0) return "(none)";
  const cells = rows.map((row) => columns.map((column) => truncate(cell(column.value(row)), column.maxWidth ?? 60)));
  const widths = columns.map((column, index) =>
    Math.max(column.header.length, ...cells.map((rowCells) => visibleWidth(rowCells[index]))),
  );
  const line = (values: string[]) =>
    values.map((value, index) => (index === values.length - 1 ? value : value + " ".repeat(widths[index] - visibleWidth(value)))).join("  ").trimEnd();
  return [line(columns.map((column) => column.header.toUpperCase())), ...cells.map(line)].join("\n");
}

export function renderKeyValues(entries: readonly (readonly [string, unknown])[]): string {
  const width = Math.max(0, ...entries.map(([key]) => key.length));
  return entries
    .map(([key, value]) => {
      const text =
        value === null || value === undefined
          ? "-"
          : typeof value === "object"
            ? JSON.stringify(value)
            : String(value);
      return `${key.padEnd(width)}  ${text}`;
    })
    .join("\n");
}

export function formatUsd(value: number | null | undefined): string {
  if (value === null || value === undefined || Number.isNaN(value)) return "-";
  return `$${value.toFixed(value >= 100 ? 0 : 2)}`;
}

export function formatDuration(milliseconds: number): string {
  const seconds = Math.max(0, Math.round(milliseconds / 1000));
  const hours = Math.floor(seconds / 3600);
  const minutes = Math.floor((seconds % 3600) / 60);
  const rest = seconds % 60;
  if (hours > 0) return `${hours}h${String(minutes).padStart(2, "0")}m`;
  if (minutes > 0) return `${minutes}m${String(rest).padStart(2, "0")}s`;
  return `${rest}s`;
}

export function serverTimestamp(value: string | null | undefined): number | null {
  if (!value) return null;
  const isoLike = /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}(\.\d+)?$/.test(value) ? `${value.replace(" ", "T")}Z` : value;
  const parsed = Date.parse(isoLike);
  return Number.isNaN(parsed) ? null : parsed;
}

export function formatTimestamp(value: string | null | undefined): string {
  const parsed = serverTimestamp(value);
  if (parsed === null) return "-";
  const date = new Date(parsed);
  const pad = (value: number) => String(value).padStart(2, "0");
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())} ${pad(date.getHours())}:${pad(date.getMinutes())}`;
}

const STATUS_TICK_MS = 50;
const REFLOWS = !process.env.XTERM_VERSION && process.env.TERM !== "linux";

export function progressBar(ratio: number, width = 24): string {
  const filled = Math.max(0, Math.min(width, Math.round(ratio * width)));
  return `${styled("█".repeat(filled), "accent")}${styled("░".repeat(width - filled), "dim")}`;
}

const LOGO = [
  "           %%@%%%%#*",
  "         %@%##*+**###+-",
  "        %@##=-----+###+-",
  "        %##+-      ###*-",
  "        ###*==    %@##+-",
  "%%%#-    *#####%%@%#*=-    #%%%#",
  "*##+-     =+#######+--     #%#*-",
  "*##*-     %@##*=+###+=     @%#+-",
  " ###*=   @%##+-  +###*+   @%#*-",
  " =*##*+#@%#*--    +*###+*@%#*--",
  "   +*#####+-       =*#####*=-",
  "    +%##*=- #%%%%%%@@%##*=--",
  "   %@##*--  %%####**+==--  %+",
  "  @%##=-    =--------    %@%*+",
  "%@%#*--                  +####+=",
];
const LOGO_RAMP = "-=+*#%@";
const LOGO_LEVELS = LOGO.map((row) => Array.from(row, (glyph) => LOGO_RAMP.indexOf(glyph)));
const LOGO_BOLD_FROM = 4;
const LOGO_SHADES = [
  [27, 74, 52],
  [36, 96, 68],
  [48, 122, 87],
  [64, 150, 108],
  [86, 184, 134],
  [128, 222, 170],
  [214, 255, 232],
];
const LOGO_SHADES_256 = [22, 29, 65, 72, 78, 115, 194];
const LOGO_INDENT = "  ";
const PANEL_MIN_WIDTH = 34;
const LOGO_COLUMNS = Math.max(...LOGO.map((row) => row.length));
const LOGO_WIDTH = LOGO_INDENT.length + LOGO_COLUMNS;
const LOGO_INK_FROM = Math.min(...LOGO.map((row, y) => row.search(/\S/) + y * 2));
const LOGO_INK_TO = Math.max(...LOGO.map((row, y) => row.length - 1 + y * 2));

const GLARE_CORE = [246, 255, 250];
const GLARE_HALO = [126, 234, 180];
const GLARE_LEAD = 6;
const GLARE_TAIL = 26;
const UNLIT = 0.2;
const FADE_IN = 0.14;
const SWEEP_FROM = 0.08;
const SWEEP_MS = 900;
const TYPE_MS = 450;
const TYPE_STAGGER = 4;
const TYPE_HOT = 3;
const WELCOME_FRAME_MS = 16;

const PROGRESS_UNLIT = 0.3;
const EDGE_LEAD = 3;
const EDGE_TAIL = 9;
const EDGE_GLOW = 0.5;
const EDGE_STEPS = 4;
const BEAM_EVERY_MS = 4500;
const BEAM_MS = 1150;
const BEAM_LEAD = 5;
const BEAM_TAIL = 14;
const BEAM_GLINT = 0.9;
const BEAM_SHEEN = 0.35;

const TRUECOLOUR_PROGRAMS = new Set(["vscode", "iTerm.app", "WezTerm", "ghostty", "Hyper"]);

interface Terminal {
  rgb: boolean;
  indexed: boolean;
  light: boolean;
}

let terminalSeen: Terminal | null = null;

function terminal(): Terminal {
  if (terminalSeen === null) {
    const { COLORTERM, WT_SESSION, TERM_PROGRAM, TERM = "", COLORFGBG = "" } = process.env;
    const background = COLORFGBG.split(";").at(-1);
    terminalSeen = {
      rgb:
        COLORTERM === "truecolor" ||
        COLORTERM === "24bit" ||
        Boolean(WT_SESSION) ||
        TRUECOLOUR_PROGRAMS.has(TERM_PROGRAM ?? "") ||
        /kitty|alacritty|direct/.test(TERM) ||
        (/^xterm/.test(TERM) && underWsl()),
      indexed: TERM.includes("256color"),
      light: background === "7" || background === "15",
    };
  }
  return terminalSeen;
}

export type PanelLine = string | { text: string; style: "bold" | "dim" } | readonly [label: string, value: string, motion?: string];

type Style = "bold" | "dim" | "accent";

function coloured(): boolean {
  return !process.env.NO_COLOR;
}

function accentCode(): string {
  const { rgb, indexed, light } = terminal();
  if (rgb) return `38;2;${LOGO_SHADES[light ? 2 : 4].join(";")}`;
  return indexed ? `38;5;${LOGO_SHADES_256[light ? 1 : 4]}` : "32";
}

export function styled(text: string, style: Style): string {
  if (!coloured() || !text) return text;
  return `\x1b[${style === "bold" ? "1" : style === "dim" ? "2" : accentCode()}m${text}\x1b[0m`;
}

function run(length: number, cell: (index: number) => readonly [glyph: string, style: string]): string {
  let text = "";
  let style = "";
  for (let index = 0; index < length; index += 1) {
    const [glyph, next] = cell(index);
    if (next !== style) text += `\x1b[0${next ? `;${next}` : ""}m`;
    style = next;
    text += glyph;
  }
  return style ? `${text}\x1b[0m` : text;
}

function mix(from: readonly number[], to: readonly number[], amount: number): number[] {
  return from.map((value, index) => value + (to[index] - value) * amount);
}

function motionStyle(heat: number): string {
  const { rgb, indexed, light } = terminal();
  const [low, middle, high] = light ? [4, 2, 0] : [2, 4, 6];
  if (rgb) {
    const [red, green, blue] = (
      heat < 0.6 ? mix(LOGO_SHADES[low], LOGO_SHADES[middle], heat / 0.6) : mix(LOGO_SHADES[middle], LOGO_SHADES[high], (heat - 0.6) / 0.4)
    ).map(Math.round);
    return `38;2;${red};${green};${blue}`;
  }
  const shade = heat < 0.4 ? low : heat < 0.85 ? middle : high;
  if (indexed) return `38;5;${LOGO_SHADES_256[shade]}`;
  return heat < 0.4 ? "2;32" : heat < 0.85 ? "32" : "1;32";
}

export function motionText(seconds: number): string {
  const colour = coloured();
  const cells = motionCells(seconds);
  return run(cells.length, (index) => [cells[index].glyph, colour && cells[index].glyph !== " " ? motionStyle(cells[index].heat) : ""]);
}

function wrapWords(text: string, width: number): string[] {
  const lines: string[] = [];
  let current = "";
  for (const word of text.split(" ")) {
    if (current && current.length + 1 + word.length > width) {
      lines.push(current);
      current = word;
    } else {
      current = current ? `${current} ${word}` : word;
    }
  }
  if (current) lines.push(current);
  return lines.map((line) => truncate(line, width));
}

interface Segment {
  text: string;
  style?: "bold" | "dim";
  drawn?: string;
}

function panelRows(panel: readonly PanelLine[], room: number): Segment[][] {
  const available = Math.max(PANEL_MIN_WIDTH, room);
  const labelWidth = Math.max(0, ...panel.map((line) => (Array.isArray(line) ? line[0].length : 0)));
  return panel.flatMap((line): Segment[][] => {
    if (typeof line === "string") return [[{ text: truncate(line, available) }]];
    if (Array.isArray(line)) {
      const [label, value, motion] = line as readonly [string, string, string?];
      const valueWidth = Math.max(8, available - labelWidth - 2 - (motion ? MOTION_CELLS + 1 : 0));
      return [
        [
          { text: label.padEnd(labelWidth), style: "dim" },
          { text: "  " },
          ...(motion ? [{ text: " ".repeat(MOTION_CELLS), drawn: motion }, { text: " " }] : []),
          { text: truncate(value, valueWidth) },
        ],
      ];
    }
    const { text: content, style } = line as { text: string; style: "bold" | "dim" };
    return wrapWords(content, available).map((part) => [{ text: part, style }]);
  });
}

function textLength(segments: readonly Segment[]): number {
  return segments.reduce((sum, { text }) => sum + text.length, 0);
}

function drawSegments(segments: readonly Segment[]): string {
  return segments.map(({ text, style, drawn }) => drawn ?? (style ? styled(text, style) : text)).join("");
}

interface Light {
  lit: boolean;
  reach: number;
  glare: number;
}

function glareAt(distance: number, lead: number, tail: number): number {
  if (distance > 0) return distance < lead ? (1 + Math.cos((Math.PI * distance) / lead)) / 2 : 0;
  return Math.max(0, 1 + distance / tail) ** 3;
}

function logoStyle(level: number, { lit, reach, glare: incoming }: Light): string {
  const { rgb, indexed, light } = terminal();
  const brightest = LOGO_RAMP.length - 1;
  const tone = (shade: number) => (light ? brightest - shade : shade);
  const glare = incoming * (0.6 + (0.4 * level) / brightest);
  const bold = (lit && level >= LOGO_BOLD_FROM) || glare > 0.7 ? "1;" : "";
  if (rgb) {
    const base = mix(light ? [255, 255, 255] : [0, 0, 0], LOGO_SHADES[tone(level)], reach);
    const halo = mix(base, light ? LOGO_SHADES[1] : GLARE_HALO, Math.min(1, glare * 1.25));
    const [red, green, blue] = mix(halo, light ? LOGO_SHADES[0] : GLARE_CORE, Math.max(0, (glare - 0.7) / 0.3)).map(Math.round);
    return `${bold}38;2;${red};${green};${blue}`;
  }
  const shade = glare > 0.7 ? brightest : lit || reach > 0.6 ? level : 0;
  if (indexed) return `${bold}38;5;${LOGO_SHADES_256[tone(shade)]}`;
  return shade >= LOGO_BOLD_FROM ? "1;32" : shade >= 2 ? "32" : "2;32";
}

function logoLines(lightAt: (position: number) => Light): string[] {
  const colour = coloured();
  return LOGO.map(
    (row, y) =>
      LOGO_INDENT +
      run(row.length, (x) => {
        const level = LOGO_LEVELS[y][x];
        if (level < 0) return [" ", ""];
        const light = lightAt(x + y * 2);
        return [colour || light.lit ? row[x] : "·", colour ? logoStyle(level, light) : ""];
      }),
  );
}

function typed(segments: readonly Segment[], shown: number): string {
  if (shown >= textLength(segments) + TYPE_HOT) return drawSegments(segments);
  const { rgb, light } = terminal();
  const hot = rgb && !light ? `1;38;2;${GLARE_HALO.join(";")}` : "1";
  let line = "";
  let start = 0;
  for (const { text, style } of segments) {
    const cool = text.slice(0, Math.max(0, shown - TYPE_HOT - start));
    const warm = text.slice(cool.length, Math.max(0, shown - start));
    line += `${style ? styled(cool, style) : cool}${warm ? `\x1b[${hot}m${warm}\x1b[0m` : ""}`;
    start += text.length;
  }
  return line;
}

function welcomeLogo(progress: number | null): string[] {
  if (progress === null) return logoLines(() => ({ lit: true, reach: 1, glare: 0 }));
  const travelled = (1 - Math.cos(Math.PI * clamp((progress - SWEEP_FROM) / (1 - SWEEP_FROM)))) / 2;
  const front = LOGO_INK_FROM - GLARE_LEAD + (LOGO_INK_TO + GLARE_TAIL + 1 - LOGO_INK_FROM + GLARE_LEAD) * travelled;
  const unlit = UNLIT * smooth(progress / FADE_IN);
  return logoLines((position) => {
    const glare = glareAt(position - front, GLARE_LEAD, GLARE_TAIL);
    const lit = position <= front;
    return { lit, reach: lit ? 1 : unlit + (1 - unlit) * glare, glare };
  });
}

function panelText(rows: readonly Segment[][], draw: (row: readonly Segment[], index: number) => string = drawSegments): string[] {
  return rows.map((row, index) => {
    const line = draw(row, index);
    return line ? `${LOGO_INDENT}${line}` : "";
  });
}

function welcomeText(progress: number | null, rows: readonly Segment[][]): string[] {
  if (progress === null) return panelText(rows);
  const reach = Math.max(0, ...rows.map((row, index) => textLength(row) + TYPE_HOT + index * TYPE_STAGGER));
  const front = reach * (1 - (1 - clamp(progress)) ** 2);
  return panelText(rows, (row, index) => typed(row, Math.floor(front - index * TYPE_STAGGER)));
}

async function play(stream: NodeJS.WriteStream, frame: (progress: number | null) => string[], milliseconds: number, moving: boolean): Promise<void> {
  const still = frame(null);
  const columns = stream.columns ?? 80;
  if (!moving || (stream.rows ?? 0) <= still.length || still.some((line) => visibleWidth(line) >= columns)) {
    stream.write(`${still.join("\n")}\n`);
    return;
  }
  const started = performance.now();
  for (let progress = 0; progress < 1; progress = (performance.now() - started) / milliseconds) {
    stream.write(`\x1b[?2026h${frame(progress).join("\n")}\x1b[${still.length - 1}A\r\x1b[?2026l`);
    await new Promise((resolve) => setTimeout(resolve, WELCOME_FRAME_MS));
  }
  stream.write(`${still.join("\n")}\n`);
}

export async function showWelcome(panel: readonly PanelLine[], stream: NodeJS.WriteStream): Promise<void> {
  const columns = stream.columns ?? 80;
  const rows = panelRows(panel, columns - 1 - LOGO_INDENT.length);
  const moving = coloured() && process.env.TERM !== "dumb" && !process.env.CI;
  const interrupted = () => {
    stream.write("\x1b[0m\x1b[J\x1b[?25h");
    process.exit(130);
  };
  process.once("SIGINT", interrupted);
  if (moving) stream.write("\x1b[?25l");
  try {
    if (columns > LOGO_WIDTH) await play(stream, (progress) => ["", ...welcomeLogo(progress)], SWEEP_MS, moving);
    await play(stream, (progress) => ["", ...welcomeText(progress, rows), ""], TYPE_MS, moving);
  } finally {
    if (moving) stream.write("\x1b[?25h");
    process.off("SIGINT", interrupted);
  }
}

function progressLogo(ratio: number): string[] {
  const front = LOGO_INK_FROM - 1 + Math.round(clamp(ratio) * (LOGO_INK_TO - LOGO_INK_FROM + 1) * EDGE_STEPS) / EDGE_STEPS;
  const beam = LOGO_INK_FROM - BEAM_LEAD + ((Date.now() % BEAM_EVERY_MS) / BEAM_MS) * (LOGO_INK_TO - LOGO_INK_FROM + BEAM_LEAD + BEAM_TAIL);
  return logoLines((position) => {
    const lit = position <= front;
    const edge = glareAt(position - front, EDGE_LEAD, EDGE_TAIL) * EDGE_GLOW;
    const passing = glareAt(position - beam, BEAM_LEAD, BEAM_TAIL);
    return {
      lit,
      reach: lit ? 1 : PROGRESS_UNLIT + (1 - PROGRESS_UNLIT) * Math.max(edge, passing),
      glare: Math.max(edge, passing * (lit ? BEAM_GLINT : BEAM_SHEEN)),
    };
  });
}

export function progressView(ratio: number, panel: readonly PanelLine[], { columns, rows }: { columns: number; rows: number }): string[] | null {
  if (columns <= LOGO_INDENT.length + PANEL_MIN_WIDTH) return null;
  const text = ["", ...panelText(panelRows(panel, columns - 1 - LOGO_INDENT.length)), ""];
  if (rows > 1 + LOGO.length + text.length) return ["", ...progressLogo(ratio), ...text];
  return rows > text.length ? text : null;
}

export class StatusLine {
  private shown: string[] = [];
  private columns = 0;
  private lastKey: string | null = null;
  private timer: ReturnType<typeof setInterval> | null = null;
  private cursorHidden = false;
  private readonly tty = Boolean(process.stderr.isTTY);

  size(): { columns: number; rows: number } {
    return { columns: process.stderr.columns ?? 120, rows: process.stderr.rows ?? 24 };
  }

  get live(): boolean {
    return this.timer !== null;
  }

  private draw(content: string | string[]): void {
    const { columns } = this.size();
    const lines = (Array.isArray(content) ? content : [content]).map((line) => truncate(line, columns - 1));
    if (this.shown.length !== lines.length || columns !== this.columns) this.erase();
    if (lines.every((line, index) => line === this.shown[index])) return;
    const body = lines.map((line, index) => (line === this.shown[index] ? "" : `${line}\x1b[K`)).join("\n");
    process.stderr.write(`\x1b[?2026h${this.shown.length > 1 ? `\x1b[${this.shown.length - 1}A` : ""}\r${body}\x1b[?2026l`);
    this.shown = lines;
    this.columns = columns;
  }

  private rowsOnScreen(): number {
    const { columns } = this.size();
    if (columns >= this.columns || !REFLOWS) return this.shown.length;
    return this.shown.reduce((rows, line) => rows + Math.max(1, Math.ceil(visibleWidth(line) / columns)), 0);
  }

  private erase(): void {
    if (this.shown.length === 0) return;
    const rows = this.rowsOnScreen();
    process.stderr.write(`${rows > 1 ? `\x1b[${rows - 1}A` : ""}\r\x1b[J`);
    this.shown = [];
  }

  private readonly interrupted = (signal: NodeJS.Signals): void => {
    this.clear();
    if (process.listenerCount(signal) === 0) process.exit(signal === "SIGINT" ? 130 : 143);
  };

  private readonly showCursor = (): void => {
    if (!this.cursorHidden) return;
    this.cursorHidden = false;
    process.off("SIGINT", this.interrupted);
    process.off("SIGTERM", this.interrupted);
    process.off("exit", this.showCursor);
    process.stderr.write("\x1b[?25h");
  };

  private hideCursor(): void {
    if (this.cursorHidden) return;
    this.cursorHidden = true;
    process.on("SIGINT", this.interrupted);
    process.on("SIGTERM", this.interrupted);
    process.on("exit", this.showCursor);
    process.stderr.write("\x1b[?25l");
  }

  private stop(): void {
    if (this.timer) clearInterval(this.timer);
    this.timer = null;
  }

  animate(render: () => string | string[], plain: string, key: string = plain): void {
    this.stop();
    if (this.tty) {
      this.hideCursor();
      this.draw(render());
      this.timer = setInterval(() => this.draw(render()), STATUS_TICK_MS);
      this.timer.unref?.();
    } else if (key !== this.lastKey) {
      process.stderr.write(`${plain}\n`);
    }
    this.lastKey = key;
  }

  busy(text: string, quiet = false): void {
    if (quiet && !this.tty) return;
    const started = Date.now();
    this.animate(() => `${motionText((Date.now() - started) / 1000)} ${text}`, text);
  }

  log(text: string): void {
    this.clear();
    process.stderr.write(`${text}\n`);
  }

  clear(): void {
    this.stop();
    this.erase();
    this.showCursor();
  }
}

function underWsl(): boolean {
  if (process.platform !== "linux") return false;
  if (process.env.WSL_DISTRO_NAME) return true;
  try {
    return /microsoft/i.test(readFileSync("/proc/version", "utf-8"));
  } catch {
    return false;
  }
}

function launchers(url: string): Launcher[] {
  if (process.platform === "darwin") return [["open", [url]]];
  if (underWsl()) {
    return [
      ["wslview", [url]],
      ["rundll32.exe", ["url.dll,FileProtocolHandler", url]],
      ["xdg-open", [url]],
    ];
  }
  if (!process.env.DISPLAY && !process.env.WAYLAND_DISPLAY) return [];
  return [["xdg-open", [url]]];
}

// Bun runs the callback of an empty write before earlier output is flushed, so the streams are ended.
export async function flushOutput(): Promise<void> {
  await Promise.all(
    [process.stdout, process.stderr].map(
      (stream) =>
        new Promise<void>((resolve) => {
          stream.on("error", () => resolve());
          stream.end(() => resolve());
        }),
    ),
  );
}

export function openBrowser(url: string): boolean {
  if (process.env.SECSTANT_NO_BROWSER) return false;
  const launcher = launchers(url).find(([command]) => Bun.which(command) !== null);
  if (!launcher) return false;
  try {
    const child = spawn(launcher[0], launcher[1], { stdio: "ignore", detached: true });
    child.once("error", () => undefined);
    child.unref();
    return true;
  } catch {
    return false;
  }
}
