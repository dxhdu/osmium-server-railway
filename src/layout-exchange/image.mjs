import { crc32, deflateSync, inflateSync } from "node:zlib";

export const maxIconBytes = 96 * 1024;
const maxSide = 128;
const signature = Buffer.from("89504e470d0a1a0a", "hex");

function chunk(type, data) {
  const output = Buffer.alloc(data.length + 12);
  output.writeUInt32BE(data.length);
  output.write(type, 4, "ascii");
  data.copy(output, 8);
  output.writeUInt32BE(crc32(output.subarray(4, -4)), output.length - 4);
  return output;
}

export function readLayoutIcon(value) {
  if (typeof value !== "string" || !value || value.length > Math.ceil(maxIconBytes / 3) * 4) return null;
  const png = Buffer.from(value, "base64");
  if (png.length > maxIconBytes || png.toString("base64") !== value || !png.subarray(0, 8).equals(signature)) return null;
  const data = [];
  let header, stride, height;
  let ended = false;
  let dataEnded = false;
  let parts = 0;
  for (let offset = 8; offset < png.length;) {
    if (++parts > 128 || png.length - offset < 12) return null;
    const length = png.readUInt32BE(offset);
    const end = offset + 8 + length;
    if (end + 4 > png.length || crc32(png.subarray(offset + 4, end)) !== png.readUInt32BE(end)) return null;
    const type = png.toString("latin1", offset + 4, offset + 8);
    const body = png.subarray(offset + 8, end);
    if (offset === 8 && type === "IHDR" && length === 13) {
      const width = body.readUInt32BE(0);
      height = body.readUInt32BE(4);
      if (!width || !height || width > maxSide || height > maxSide ||
        body[8] !== 8 || ![2, 6].includes(body[9]) || body[10] || body[11] || body[12]) return null;
      header = body;
      stride = width * (body[9] === 6 ? 4 : 3) + 1;
    } else if (header && type === "IDAT" && !dataEnded) {
      data.push(body);
    } else if (header && type === "IEND" && !length && end + 4 === png.length) {
      ended = true;
    } else if (header && /^[a-z][A-Za-z]{3}$/.test(type) && !["acTL", "fcTL", "fdAT", "tRNS"].includes(type)) {
      if (data.length) dataEnded = true;
    } else {
      return null;
    }
    offset = end + 4;
  }
  if (!ended || !data.length) return null;
  try {
    const compressed = Buffer.concat(data);
    const { buffer: pixels, engine } = inflateSync(compressed, { maxOutputLength: stride * height, info: true });
    if (engine.bytesWritten !== compressed.length || pixels.length !== stride * height) return null;
    for (let row = 0; row < height; row++) if (pixels[row * stride] > 4) return null;
    const result = Buffer.concat([signature, chunk("IHDR", header), chunk("IDAT", deflateSync(pixels)),
      chunk("IEND", Buffer.alloc(0))]);
    return result.length <= maxIconBytes ? result.toString("base64") : null;
  } catch {
    return null;
  }
}
