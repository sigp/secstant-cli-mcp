import { spawn } from "node:child_process";
import { readFileSync } from "node:fs";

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

function truncate(text: string, width: number): string {
  return text.length > width ? `${text.slice(0, Math.max(1, width - 1))}…` : text;
}

export function renderTable<T>(rows: readonly T[], columns: readonly Column<T>[]): string {
  if (rows.length === 0) return "(none)";
  const cells = rows.map((row) => columns.map((column) => truncate(cell(column.value(row)), column.maxWidth ?? 60)));
  const widths = columns.map((column, index) =>
    Math.max(column.header.length, ...cells.map((rowCells) => rowCells[index].length)),
  );
  const line = (values: string[]) =>
    values.map((value, index) => (index === values.length - 1 ? value : value.padEnd(widths[index]))).join("  ").trimEnd();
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

const SPINNER_FRAMES = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
const ANIMATION_MS = 100;

export function spinnerFrame(now: number = Date.now()): string {
  return SPINNER_FRAMES[Math.floor(now / ANIMATION_MS) % SPINNER_FRAMES.length];
}

export function progressBar(ratio: number, width = 24): string {
  const filled = Math.max(0, Math.min(width, Math.round(ratio * width)));
  return `${"█".repeat(filled)}${"░".repeat(width - filled)}`;
}

const LOGO_PIXELS = [
  "..........######...........",
  ".........#########.........",
  "........###########........",
  ".......#####...#####.......",
  ".......####.....####.......",
  ".......####.....####.......",
  ".......####.....####.......",
  ".......######.######.......",
  "####....###########....####",
  "####.....#########.....####",
  "####.....#########.....####",
  "####....###########....####",
  ".####...####..#####...####.",
  ".#####.#####...#####.#####.",
  "..#########.....#########..",
  "...#######.......#######...",
  "....#####.......#######....",
  "....####...###########.....",
  "...#####..##########...#...",
  "..#####...#######.....###..",
  ".#####...............#####.",
  "#####.................#####",
];
const LOGO_INDENT = "  ";
const LOGO_GAP = 4;
const PANEL_MIN_WIDTH = 34;
const LOGO_WIDTH = LOGO_INDENT.length + LOGO_PIXELS[0].length;
export const LOGO_HEIGHT = LOGO_PIXELS.length / 2;
export const LOGO_PANEL_COLUMNS = LOGO_WIDTH + LOGO_GAP + PANEL_MIN_WIDTH + 1;

const TODO = { fg: "90", bg: "100" };
const ACCENT_LOW = [0x2c, 0x67, 0x4b];
const ACCENT_HIGH = [0x50, 0xae, 0x80];
const ACCENT_256 = "72";
const BREATH_MS = 2400;
const TRUECOLOUR_PROGRAMS = new Set(["vscode", "iTerm.app", "WezTerm", "ghostty", "Hyper"]);

function trueColour(): boolean {
  const { COLORTERM, WT_SESSION, TERM_PROGRAM, TERM } = process.env;
  if (COLORTERM === "truecolor" || COLORTERM === "24bit" || WT_SESSION) return true;
  return TRUECOLOUR_PROGRAMS.has(TERM_PROGRAM ?? "") || /kitty|alacritty|direct/.test(TERM ?? "");
}

function accentTone(now: number = Date.now()): { fg: string; bg: string } {
  if (!trueColour()) {
    return (process.env.TERM ?? "").includes("256color") ? { fg: `38;5;${ACCENT_256}`, bg: `48;5;${ACCENT_256}` } : { fg: "32", bg: "42" };
  }
  const phase = (Math.sin((now / BREATH_MS) * 2 * Math.PI) + 1) / 2;
  const [red, green, blue] = ACCENT_LOW.map((low, index) => Math.round(low + (ACCENT_HIGH[index] - low) * phase));
  return { fg: `38;2;${red};${green};${blue}`, bg: `48;2;${red};${green};${blue}` };
}

export type PanelLine = string | { text: string; style: "bold" | "dim" } | readonly [label: string, value: string];

function coloured(): boolean {
  return !process.env.NO_COLOR;
}

function styled(text: string, style: "bold" | "dim"): string {
  return coloured() && text ? `\x1b[${style === "bold" ? "1" : "2"}m${text}\x1b[0m` : text;
}

function logoLines(ratio: number | null): string[] {
  const colour = coloured() && ratio !== null;
  const DONE = accentTone();
  const width = LOGO_PIXELS[0].length;
  const position = Math.max(0, Math.min(1, ratio ?? 1)) * LOGO_PIXELS.length;
  const fullRows = Math.floor(position);
  const partial = Math.round((position - fullRows) * width);
  const ink = (x: number, y: number) => LOGO_PIXELS[y][x] === "#";
  const done = (x: number, y: number) => y < fullRows || (y === fullRows && x < partial);
  const lines: string[] = [];
  for (let y = 0; y < LOGO_PIXELS.length; y += 2) {
    let line = LOGO_INDENT;
    let style = "";
    const paint = (next: string, glyph: string) => {
      if (colour && next !== style) line += `\x1b[0${next ? `;${next}` : ""}m`;
      style = next;
      line += glyph;
    };
    for (let x = 0; x < width; x += 1) {
      const top = ink(x, y);
      const bottom = ink(x, y + 1);
      if (!top && !bottom) {
        paint("", " ");
        continue;
      }
      const topTone = done(x, y) ? DONE : TODO;
      const bottomTone = done(x, y + 1) ? DONE : TODO;
      if (!colour) {
        const filled = top ? done(x, y) : done(x, y + 1);
        paint("", !filled ? "░" : top && bottom ? "█" : top ? "▀" : "▄");
      } else if (top && bottom) {
        if (topTone === bottomTone) paint(topTone.fg, "█");
        else paint(`${topTone.fg};${bottomTone.bg}`, "▀");
      } else if (top) {
        paint(topTone.fg, "▀");
      } else {
        paint(bottomTone.fg, "▄");
      }
    }
    lines.push(colour ? `${line}\x1b[0m` : line);
  }
  return lines;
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

export function besideLogo(ratio: number | null, panel: readonly PanelLine[], columns: number): string[] {
  const available = Math.max(PANEL_MIN_WIDTH, columns - 1 - LOGO_WIDTH - LOGO_GAP);
  const labelWidth = Math.max(0, ...panel.map((line) => (Array.isArray(line) ? line[0].length : 0)));
  const text = panel.flatMap((line) => {
    if (typeof line === "string") return truncate(line, available);
    if (Array.isArray(line)) {
      const [label, value] = line as readonly [string, string];
      return `${styled(label.padEnd(labelWidth), "dim")}  ${truncate(value, Math.max(8, available - labelWidth - 2))}`;
    }
    const { text: content, style } = line as { text: string; style: "bold" | "dim" };
    return wrapWords(content, available).map((part) => styled(part, style));
  });
  const logo = logoLines(ratio);
  const offset = Math.max(0, Math.floor((logo.length - text.length) / 2));
  const height = Math.max(logo.length, offset + text.length);
  const blank = " ".repeat(LOGO_WIDTH);
  const rows = Array.from({ length: height }, (_, index) => {
    const right = text[index - offset] ?? "";
    return `${logo[index] ?? blank}${right ? `${" ".repeat(LOGO_GAP)}${right}` : ""}`;
  });
  return ["", ...rows, ""];
}

export class StatusLine {
  private active = false;
  private drawn = 0;
  private lastKey: string | null = null;
  private timer: ReturnType<typeof setInterval> | null = null;
  private readonly tty = Boolean(process.stderr.isTTY);

  size(): { columns: number; rows: number } {
    return { columns: process.stderr.columns ?? 120, rows: process.stderr.rows ?? 24 };
  }

  private draw(content: string | string[]): void {
    const lines = Array.isArray(content) ? content : [content];
    if (this.drawn !== lines.length) this.erase();
    const width = this.size().columns - 1;
    const body = lines.map((line) => `\x1b[2K${line.includes("\x1b[") ? line : truncate(line, width)}`).join("\n");
    process.stderr.write(`${this.drawn > 1 ? `\x1b[${this.drawn - 1}A` : ""}\r${body}`);
    this.drawn = lines.length;
    this.active = true;
  }

  private erase(): void {
    if (this.drawn === 0) return;
    const up = this.drawn > 1 ? `\x1b[${this.drawn - 1}A` : "";
    process.stderr.write(`${up}\r${Array.from({ length: this.drawn }, () => "\x1b[2K").join("\n")}${up}\r`);
    this.drawn = 0;
    this.active = false;
  }

  private stop(): void {
    if (this.timer) clearInterval(this.timer);
    this.timer = null;
  }

  animate(render: () => string | string[], plain: string, key: string = plain): void {
    this.stop();
    if (this.tty) {
      this.draw(render());
      this.timer = setInterval(() => this.draw(render()), ANIMATION_MS);
      this.timer.unref?.();
    } else if (key !== this.lastKey) {
      process.stderr.write(`${plain}\n`);
    }
    this.lastKey = key;
  }

  log(text: string): void {
    this.clear();
    process.stderr.write(`${text}\n`);
  }

  clear(): void {
    this.stop();
    if (this.active && this.tty) this.erase();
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
  if (process.platform === "win32") return [["rundll32", ["url.dll,FileProtocolHandler", url]]];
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
