/**
 * Compact, zero-dependency ISO/IEC 18004 QR Code encoder (Byte mode, ECC Level L, Versions 1-6).
 * Used locally by setup.mjs to display Google Authenticator QR codes in the terminal
 * without ever sending TOTP secrets over the network.
 */

const VERSIONS = Object.freeze([
  null,
  { size: 21, dataBytes: 19, blocks: 1, ecPerBlock: 7, align: [] },
  { size: 25, dataBytes: 34, blocks: 1, ecPerBlock: 10, align: [6, 18] },
  { size: 29, dataBytes: 55, blocks: 1, ecPerBlock: 15, align: [6, 22] },
  { size: 33, dataBytes: 80, blocks: 1, ecPerBlock: 20, align: [6, 26] },
  { size: 37, dataBytes: 108, blocks: 1, ecPerBlock: 26, align: [6, 30] },
  { size: 41, dataBytes: 136, blocks: 2, ecPerBlock: 18, align: [6, 34] },
]);

// GF(256) with primitive polynomial x^8 + x^4 + x^3 + x^2 + 1 (0x11d)
const GF_EXP = new Uint8Array(512);
const GF_LOG = new Uint8Array(256);
{
  let x = 1;
  for (let i = 0; i < 255; i += 1) {
    GF_EXP[i] = x;
    GF_LOG[x] = i;
    x <<= 1;
    if (x & 0x100) {
      x ^= 0x11d;
    }
  }
  for (let i = 255; i < 512; i += 1) {
    GF_EXP[i] = GF_EXP[i - 255];
  }
}

function gfMul(a, b) {
  if (a === 0 || b === 0) {
    return 0;
  }
  return GF_EXP[GF_LOG[a] + GF_LOG[b]];
}

function buildGeneratorPoly(degree) {
  let poly = [1];
  for (let i = 0; i < degree; i += 1) {
    const next = new Array(poly.length + 1).fill(0);
    const factor = GF_EXP[i];
    for (let j = 0; j < poly.length; j += 1) {
      next[j] ^= poly[j];
      next[j + 1] ^= gfMul(poly[j], factor);
    }
    poly = next;
  }
  return poly;
}

export function computeReedSolomon(data, ecCount) {
  const gen = buildGeneratorPoly(ecCount);
  const remainder = new Uint8Array(ecCount);

  for (const byte of data) {
    const factor = byte ^ remainder[0];
    remainder.copyWithin(0, 1);
    remainder[ecCount - 1] = 0;
    for (let j = 0; j < ecCount; j += 1) {
      remainder[j] ^= gfMul(gen[j + 1], factor);
    }
  }
  return remainder;
}

function selectVersion(byteLength) {
  for (let v = 1; v < VERSIONS.length; v += 1) {
    // 4-bit mode + 8-bit length + 8*N payload bits <= dataBytes*8
    if (byteLength <= VERSIONS[v].dataBytes - 2) {
      return v;
    }
  }
  throw new Error(`QR payload too long (${byteLength} bytes, max 134)`);
}

function encodeDataCodewords(bytes, totalDataBytes) {
  const bits = [];
  const pushBits = (val, count) => {
    for (let i = count - 1; i >= 0; i -= 1) {
      bits.push((val >>> i) & 1);
    }
  };

  pushBits(0b0100, 4); // Byte mode
  pushBits(bytes.length, 8);
  for (const b of bytes) {
    pushBits(b, 8);
  }

  const maxBits = totalDataBytes * 8;
  const terminatorLen = Math.min(4, maxBits - bits.length);
  pushBits(0, terminatorLen);
  while (bits.length % 8 !== 0) {
    bits.push(0);
  }

  const codewords = [];
  for (let i = 0; i < bits.length; i += 8) {
    let val = 0;
    for (let j = 0; j < 8; j += 1) {
      val = (val << 1) | bits[i + j];
    }
    codewords.push(val);
  }

  const padBytes = [0xec, 0x11];
  let padIdx = 0;
  while (codewords.length < totalDataBytes) {
    codewords.push(padBytes[padIdx % 2]);
    padIdx += 1;
  }

  return Uint8Array.from(codewords);
}

function buildFinalCodewords(bytes, spec) {
  const data = encodeDataCodewords(bytes, spec.dataBytes);
  const blockDataLen = spec.dataBytes / spec.blocks;
  const dataBlocks = [];
  const ecBlocks = [];

  for (let b = 0; b < spec.blocks; b += 1) {
    const slice = data.subarray(b * blockDataLen, (b + 1) * blockDataLen);
    dataBlocks.push(slice);
    ecBlocks.push(computeReedSolomon(slice, spec.ecPerBlock));
  }

  const result = [];
  for (let i = 0; i < blockDataLen; i += 1) {
    for (let b = 0; b < spec.blocks; b += 1) {
      result.push(dataBlocks[b][i]);
    }
  }
  for (let i = 0; i < spec.ecPerBlock; i += 1) {
    for (let b = 0; b < spec.blocks; b += 1) {
      result.push(ecBlocks[b][i]);
    }
  }
  return Uint8Array.from(result);
}

function placeFinder(grid, isFunc, row, col) {
  const size = grid.length;
  for (let dr = -1; dr <= 7; dr += 1) {
    for (let dc = -1; dc <= 7; dc += 1) {
      const r = row + dr;
      const c = col + dc;
      if (r < 0 || r >= size || c < 0 || c >= size) {
        continue;
      }
      const inOuter = dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6;
      const onBorder = dr === 0 || dr === 6 || dc === 0 || dc === 6;
      const inCenter = dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4;
      grid[r][c] = inOuter && (onBorder || inCenter) ? 1 : 0;
      isFunc[r][c] = true;
    }
  }
}

function placeAlignment(grid, isFunc, centerRow, centerCol) {
  for (let dr = -2; dr <= 2; dr += 1) {
    for (let dc = -2; dc <= 2; dc += 1) {
      const dist = Math.max(Math.abs(dr), Math.abs(dc));
      grid[centerRow + dr][centerCol + dc] = dist === 1 ? 0 : 1;
      isFunc[centerRow + dr][centerCol + dc] = true;
    }
  }
}

function placeFunctionPatterns(grid, isFunc, spec) {
  const size = spec.size;
  placeFinder(grid, isFunc, 0, 0);
  placeFinder(grid, isFunc, 0, size - 7);
  placeFinder(grid, isFunc, size - 7, 0);

  for (let i = 8; i < size - 8; i += 1) {
    const bit = i % 2 === 0 ? 1 : 0;
    grid[6][i] = bit;
    isFunc[6][i] = true;
    grid[i][6] = bit;
    isFunc[i][6] = true;
  }

  for (const r of spec.align) {
    for (const c of spec.align) {
      if (!isFunc[r][c]) {
        placeAlignment(grid, isFunc, r, c);
      }
    }
  }

  // Reserve format info cells and set dark module
  for (let i = 0; i <= 8; i += 1) {
    isFunc[8][i] = true;
    isFunc[i][8] = true;
  }
  for (let i = size - 8; i < size; i += 1) {
    isFunc[8][i] = true;
    isFunc[i][8] = true;
  }
  grid[size - 8][8] = 1;
  isFunc[size - 8][8] = true;
}

function placeDataBits(grid, isFunc, codewords) {
  const size = grid.length;
  let bitIndex = 0;
  const totalBits = codewords.length * 8;
  let upward = true;

  for (let col = size - 1; col >= 1; col -= 2) {
    if (col === 6) {
      col -= 1;
    }
    for (let step = 0; step < size; step += 1) {
      const row = upward ? size - 1 - step : step;
      for (let dx = 0; dx < 2; dx += 1) {
        const c = col - dx;
        if (isFunc[row][c]) {
          continue;
        }
        let bit = 0;
        if (bitIndex < totalBits) {
          const byteVal = codewords[bitIndex >>> 3];
          bit = (byteVal >>> (7 - (bitIndex & 7))) & 1;
        }
        grid[row][c] = bit;
        bitIndex += 1;
      }
    }
    upward = !upward;
  }
}

export function computeFormatBits(eccLevelBits, maskPattern) {
  const data = (eccLevelBits << 3) | maskPattern;
  let rem = data << 10;
  const poly = 0b10100110111;
  for (let bit = 14; bit >= 10; bit -= 1) {
    if ((rem >>> bit) & 1) {
      rem ^= poly << (bit - 10);
    }
  }
  return ((data << 10) | rem) ^ 0b101010000010010;
}

function writeFormatInfo(grid, maskPattern) {
  const size = grid.length;
  // ECC Level L = 0b01
  const bits = computeFormatBits(0b01, maskPattern);
  const getBit = (i) => (bits >>> i) & 1;

  for (let i = 0; i <= 5; i += 1) {
    grid[8][i] = getBit(14 - i);
  }
  grid[8][7] = getBit(8);
  grid[8][8] = getBit(7);
  grid[7][8] = getBit(6);
  for (let i = 0; i <= 5; i += 1) {
    grid[5 - i][8] = getBit(5 - i);
  }

  for (let i = 0; i <= 7; i += 1) {
    grid[8][size - 1 - i] = getBit(i);
  }
  for (let i = 0; i <= 6; i += 1) {
    grid[size - 1 - i][8] = getBit(14 - i);
  }
}

function applyMask(grid, isFunc, maskId) {
  const size = grid.length;
  for (let r = 0; r < size; r += 1) {
    for (let c = 0; c < size; c += 1) {
      if (isFunc[r][c]) {
        continue;
      }
      if (maskId === 0 && (r + c) % 2 === 0) {
        grid[r][c] ^= 1;
      }
    }
  }
}

export function encodeQrMatrix(text) {
  const bytes = Buffer.from(String(text), 'utf8');
  const version = selectVersion(bytes.length);
  const spec = VERSIONS[version];
  const codewords = buildFinalCodewords(bytes, spec);

  const grid = Array.from({ length: spec.size }, () => new Uint8Array(spec.size));
  const isFunc = Array.from({ length: spec.size }, () => new Array(spec.size).fill(false));

  placeFunctionPatterns(grid, isFunc, spec);
  placeDataBits(grid, isFunc, codewords);

  const maskPattern = 0;
  applyMask(grid, isFunc, maskPattern);
  writeFormatInfo(grid, maskPattern);

  return grid;
}

export function renderQrAscii(text, quietZone = 2) {
  const matrix = encodeQrMatrix(text);
  const size = matrix.length;
  const total = size + quietZone * 2;

  const isDark = (r, c) => {
    const mr = r - quietZone;
    const mc = c - quietZone;
    if (mr < 0 || mr >= size || mc < 0 || mc >= size) {
      return false;
    }
    return matrix[mr][mc] === 1;
  };

  // Render white background / black modules using Unicode half-blocks (invert for dark terminals)
  const lines = [];
  for (let r = 0; r < total; r += 2) {
    let line = '';
    for (let c = 0; c < total; c += 1) {
      const topWhite = !isDark(r, c);
      const bottomWhite = r + 1 < total ? !isDark(r + 1, c) : true;
      if (topWhite && bottomWhite) {
        line += '█';
      } else if (topWhite) {
        line += '▀';
      } else if (bottomWhite) {
        line += '▄';
      } else {
        line += ' ';
      }
    }
    lines.push(line);
  }
  return lines.join('\n');
}
