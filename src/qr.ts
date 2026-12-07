/**
 * A QR code encoder (ISO 18004), for the `otpauth://` link of two-factor login and nothing more:
 * byte mode, error-correction level M, versions 1 to 10 (up to 213 bytes).
 */

// per version, index = version - 1
const totalCodewords = [26, 44, 70, 100, 134, 172, 196, 242, 292, 346];
const ecPerBlock = [10, 16, 26, 18, 24, 16, 18, 22, 22, 26];
const blockCount = [1, 1, 1, 2, 2, 4, 4, 4, 5, 5];
const alignment = [[], [6, 18], [6, 22], [6, 26], [6, 30], [6, 34], [6, 22, 38], [6, 24, 42], [6, 26, 46], [6, 28, 50]];

// GF(256) with the polynomial x^8 + x^4 + x^3 + x^2 + 1
const exp: number[] = [];
const log: number[] = [];
for (let i = 0, x = 1; i < 255; i++) {
	exp[i] = exp[i + 255] = x;
	log[x] = i;
	x <<= 1;
	if (x & 256) x ^= 0x11d;
}
const mul = (a: number, b: number) => (a && b ? exp[log[a] + log[b]] : 0);

/** The Reed-Solomon error-correction codewords of a block. */
export function reedSolomon(data: number[], ecLength: number): number[] {
	let generator = [1];
	for (let i = 0; i < ecLength; i++) {
		const next = [...generator, 0];
		for (let j = 0; j < generator.length; j++) next[j + 1] ^= mul(generator[j], exp[i]);
		generator = next;
	}
	const rest = new Array<number>(ecLength).fill(0);
	for (const byte of data) {
		const factor = byte ^ rest.shift()!;
		rest.push(0);
		for (let i = 0; i < ecLength; i++) rest[i] ^= mul(generator[i + 1], factor);
	}
	return rest;
}

/** The 15 format bits: level M (00) and the mask, with their BCH code. */
export function formatBits(mask: number): number {
	let rest = mask;
	for (let i = 0; i < 10; i++) rest = (rest << 1) ^ ((rest >>> 9) * 0x537);
	return ((mask << 10) | rest) ^ 0x5412;
}

/** The 18 version bits of versions 7 and up. */
export function versionBits(version: number): number {
	let rest = version;
	for (let i = 0; i < 12; i++) rest = (rest << 1) ^ ((rest >>> 11) * 0x1f25);
	return (version << 12) | rest;
}

/** The data and error-correction codewords of every block, interleaved as the symbol holds them. */
function codewords(bytes: Buffer, version: number): number[] {
	const blocks = blockCount[version - 1];
	const ec = ecPerBlock[version - 1];
	const length = totalCodewords[version - 1] - blocks * ec;

	const bits: number[] = [];
	const push = (value: number, size: number) => {
		for (let i = size - 1; i >= 0; i--) bits.push((value >>> i) & 1);
	};
	push(0b0100, 4); // byte mode
	push(bytes.length, version < 10 ? 8 : 16);
	for (const byte of bytes) push(byte, 8);
	push(0, Math.min(4, length * 8 - bits.length));
	push(0, (8 - (bits.length % 8)) % 8);
	const data: number[] = [];
	for (let i = 0; i < bits.length; i += 8) data.push(parseInt(bits.slice(i, i + 8).join(''), 2));
	for (let i = 0; data.length < length; i++) data.push(i % 2 ? 0x11 : 0xec);

	// the last `length % blocks` blocks take one data codeword more
	const short = Math.floor(length / blocks);
	let at = 0;
	const split = Array.from({ length: blocks }, (_, i) => data.slice(at, (at += short + (i >= blocks - (length % blocks) ? 1 : 0))));
	const checks = split.map((block) => reedSolomon(block, ec));

	const interleaved: number[] = [];
	for (let i = 0; i <= short; i++) for (const block of split) if (i < block.length) interleaved.push(block[i]);
	for (let i = 0; i < ec; i++) for (const block of checks) interleaved.push(block[i]);
	return interleaved;
}

const masks: ((x: number, y: number) => number)[] = [
	(x, y) => (x + y) % 2,
	(_, y) => y % 2,
	(x) => x % 3,
	(x, y) => (x + y) % 3,
	(x, y) => (Math.floor(y / 2) + Math.floor(x / 3)) % 2,
	(x, y) => ((x * y) % 2) + ((x * y) % 3),
	(x, y) => (((x * y) % 2) + ((x * y) % 3)) % 2,
	(x, y) => (((x + y) % 2) + ((x * y) % 3)) % 2,
];

/** How hard a symbol is to scan; the mask with the lowest score is used. */
function penalty(modules: boolean[][]): number {
	const size = modules.length;
	const rows = modules.map((row) => row.map((dark) => (dark ? '1' : '0')).join(''));
	const columns = rows.map((_, x) => rows.map((row) => row[x]).join(''));
	let score = 0;
	for (const line of [...rows, ...columns]) {
		for (const run of line.match(/0{5,}|1{5,}/g) ?? []) score += run.length - 2;
		score += 40 * (line.match(/(?=10111010000|00001011101)/g)?.length ?? 0);
	}
	for (let y = 0; y < size - 1; y++) {
		for (let x = 0; x < size - 1; x++) {
			const dark = modules[y][x];
			if (modules[y][x + 1] === dark && modules[y + 1][x] === dark && modules[y + 1][x + 1] === dark) score += 3;
		}
	}
	const percent = (rows.join('').replaceAll('0', '').length * 100) / (size * size);
	return score + 10 * Math.floor(Math.abs(percent - 50) / 5);
}

/** The modules of the QR code of `text` (`[y][x]`, true is dark), or null when it is too long. */
export function qrMatrix(text: string): boolean[][] | null {
	const bytes = Buffer.from(text, 'utf8');
	// the mode takes 4 bits and the length 8 (16 from version 10)
	const index = totalCodewords.findIndex(
		(total, i) => bytes.length <= total - blockCount[i] * ecPerBlock[i] - (i < 9 ? 2 : 3),
	);
	if (index < 0) return null;
	const version = index + 1;
	const size = 17 + 4 * version;

	const modules = Array.from({ length: size }, () => new Array<boolean>(size).fill(false));
	/** Modules of the patterns, which hold no data and aren't masked. */
	const reserved = Array.from({ length: size }, () => new Array<boolean>(size).fill(false));
	const set = (x: number, y: number, dark: boolean) => {
		modules[y][x] = dark;
		reserved[y][x] = true;
	};

	// timing patterns, which the finder and alignment patterns draw over
	for (let i = 0; i < size; i++) {
		set(6, i, i % 2 === 0);
		set(i, 6, i % 2 === 0);
	}
	// finder patterns with their separators, around three corners
	for (const [cx, cy] of [[3, 3], [size - 4, 3], [3, size - 4]]) {
		for (let dy = -4; dy <= 4; dy++) {
			for (let dx = -4; dx <= 4; dx++) {
				const x = cx + dx;
				const y = cy + dy;
				const ring = Math.max(Math.abs(dx), Math.abs(dy));
				if (x >= 0 && x < size && y >= 0 && y < size) set(x, y, ring !== 2 && ring !== 4);
			}
		}
	}
	const centres = alignment[index];
	const last = centres.length - 1;
	for (let i = 0; i <= last; i++) {
		for (let j = 0; j <= last; j++) {
			// not where the finder patterns are
			if ((i === 0 && j === 0) || (i === 0 && j === last) || (i === last && j === 0)) continue;
			for (let dy = -2; dy <= 2; dy++) {
				for (let dx = -2; dx <= 2; dx++) set(centres[i] + dx, centres[j] + dy, Math.max(Math.abs(dx), Math.abs(dy)) !== 1);
			}
		}
	}
	if (version >= 7) {
		const bits = versionBits(version);
		for (let i = 0; i < 18; i++) {
			const dark = ((bits >>> i) & 1) === 1;
			const a = size - 11 + (i % 3);
			const b = Math.floor(i / 3);
			set(a, b, dark);
			set(b, a, dark);
		}
	}
	// two copies of the format bits; drawn once to reserve the modules and again for the chosen mask
	const drawFormat = (mask: number) => {
		const bits = formatBits(mask);
		const dark = (i: number) => ((bits >>> i) & 1) === 1;
		for (let i = 0; i <= 5; i++) set(8, i, dark(i));
		set(8, 7, dark(6));
		set(8, 8, dark(7));
		set(7, 8, dark(8));
		for (let i = 9; i < 15; i++) set(14 - i, 8, dark(i));
		for (let i = 0; i < 8; i++) set(size - 1 - i, 8, dark(i));
		for (let i = 8; i < 15; i++) set(8, size - 15 + i, dark(i));
		set(8, size - 8, true); // the dark module
	};
	drawFormat(0);

	// the data goes in two columns at a time from the right, up and down in turn
	const data = codewords(bytes, version);
	let bit = 0;
	for (let right = size - 1; right >= 1; right -= 2) {
		if (right === 6) right = 5; // the vertical timing pattern
		const upward = ((right + 1) & 2) === 0;
		for (let step = 0; step < size; step++) {
			const y = upward ? size - 1 - step : step;
			for (const x of [right, right - 1]) {
				if (reserved[y][x]) continue;
				// the few modules past the last codeword stay light
				modules[y][x] = bit < data.length * 8 && ((data[bit >>> 3] >>> (7 - (bit & 7))) & 1) === 1;
				bit++;
			}
		}
	}

	const apply = (mask: number) => {
		for (let y = 0; y < size; y++) {
			for (let x = 0; x < size; x++) if (!reserved[y][x] && masks[mask](x, y) === 0) modules[y][x] = !modules[y][x];
		}
		drawFormat(mask);
	};
	let best = { mask: 0, score: Infinity };
	for (let mask = 0; mask < masks.length; mask++) {
		apply(mask);
		const score = penalty(modules);
		if (score < best.score) best = { mask, score };
		apply(mask); // masking twice undoes it
	}
	apply(best.mask);
	return modules;
}

/** The QR code of `text` as an SVG with its quiet zone, or null when it is too long. */
export function qrSvg(text: string): string | null {
	const modules = qrMatrix(text);
	if (!modules) return null;
	const path = modules.flatMap((row, y) => row.map((dark, x) => (dark ? `M${x + 4},${y + 4}h1v1h-1z` : ''))).join('');
	const size = modules.length + 8;
	return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${size} ${size}" shape-rendering="crispEdges"><rect width="100%" height="100%" fill="#fff"/><path fill="#000" d="${path}"/></svg>`;
}
