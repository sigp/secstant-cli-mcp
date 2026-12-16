import { crc32, deflateRawSync, gzipSync, inflateRawSync } from "node:zlib";

export interface ArchiveEntry {
  name: string;
  data: Uint8Array;
  mode: number;
}

const TAR_BLOCK = 512;
const ZIP_LIMIT = 0xffffffff;

function octal(value: number, width: number): string {
  return `${value.toString(8).padStart(width - 1, "0")}\0`;
}

function tarHeader(entry: ArchiveEntry, modified: Date): Buffer {
  const name = Buffer.from(entry.name);
  if (name.length > 100) throw new Error(`${entry.name} is too long for a tar header`);
  const header = Buffer.alloc(TAR_BLOCK);
  name.copy(header, 0);
  header.write(octal(entry.mode & 0o7777, 8), 100);
  header.write(octal(0, 8), 108);
  header.write(octal(0, 8), 116);
  header.write(octal(entry.data.length, 12), 124);
  header.write(octal(Math.floor(modified.getTime() / 1000), 12), 136);
  header.write("        ", 148);
  header.write("0", 156);
  header.write("ustar\0" + "00", 257);
  const sum = header.reduce((total, byte) => total + byte, 0);
  header.write(`${sum.toString(8).padStart(6, "0")}\0 `, 148);
  return header;
}

export function tarGz(entries: ArchiveEntry[], modified = new Date()): Buffer {
  const parts: Uint8Array[] = [];
  for (const entry of entries) {
    parts.push(tarHeader(entry, modified), entry.data, Buffer.alloc((TAR_BLOCK - (entry.data.length % TAR_BLOCK)) % TAR_BLOCK));
  }
  parts.push(Buffer.alloc(TAR_BLOCK * 2));
  return gzipSync(Buffer.concat(parts));
}

function dosTime(modified: Date): { time: number; date: number } {
  return {
    time: (modified.getHours() << 11) | (modified.getMinutes() << 5) | (modified.getSeconds() >> 1),
    date: ((Math.max(1980, modified.getFullYear()) - 1980) << 9) | ((modified.getMonth() + 1) << 5) | modified.getDate(),
  };
}

export function zip(entries: ArchiveEntry[], modified = new Date()): Buffer {
  const { time, date } = dosTime(modified);
  const files: Buffer[] = [];
  const directory: Buffer[] = [];
  let offset = 0;
  for (const entry of entries) {
    const name = Buffer.from(entry.name);
    const packed = deflateRawSync(entry.data);
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt16LE(0x0800, 6);
    local.writeUInt16LE(8, 8);
    local.writeUInt16LE(time, 10);
    local.writeUInt16LE(date, 12);
    local.writeUInt32LE(crc32(entry.data), 14);
    local.writeUInt32LE(packed.length, 18);
    local.writeUInt32LE(entry.data.length, 22);
    local.writeUInt16LE(name.length, 26);

    const central = Buffer.alloc(46);
    central.writeUInt32LE(0x02014b50, 0);
    central.writeUInt16LE((3 << 8) | 20, 4);
    local.copy(central, 6, 4, 30);
    central.writeUInt32LE(((0o100000 | (entry.mode & 0o7777)) << 16) >>> 0, 38);
    central.writeUInt32LE(offset, 42);

    files.push(local, name, packed);
    directory.push(central, name);
    offset += local.length + name.length + packed.length;
  }
  const directorySize = directory.reduce((total, part) => total + part.length, 0);
  if (offset + directorySize > ZIP_LIMIT) throw new Error("the archive is too large for a zip file without zip64");
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(entries.length, 8);
  end.writeUInt16LE(entries.length, 10);
  end.writeUInt32LE(directorySize, 12);
  end.writeUInt32LE(offset, 16);
  return Buffer.concat([...files, ...directory, end]);
}

export function unzip(archive: Uint8Array, name: string): Uint8Array {
  const zip = Buffer.from(archive.buffer, archive.byteOffset, archive.byteLength);
  const end = zip.lastIndexOf(Buffer.from([0x50, 0x4b, 0x05, 0x06]));
  if (end >= 0) {
    let offset = zip.readUInt32LE(end + 16);
    for (let index = 0; index < zip.readUInt16LE(end + 10) && zip.readUInt32LE(offset) === 0x02014b50; index += 1) {
      const nameLength = zip.readUInt16LE(offset + 28);
      if (zip.toString("utf-8", offset + 46, offset + 46 + nameLength) === name) {
        const local = zip.readUInt32LE(offset + 42);
        const start = local + 30 + zip.readUInt16LE(local + 26) + zip.readUInt16LE(local + 28);
        const data = zip.subarray(start, start + zip.readUInt32LE(offset + 20));
        return zip.readUInt16LE(offset + 10) === 0 ? data : inflateRawSync(data);
      }
      offset += 46 + nameLength + zip.readUInt16LE(offset + 30) + zip.readUInt16LE(offset + 32);
    }
  }
  throw new Error(`the archive has no ${name}`);
}
