import { describe, expect, it } from 'vitest';
import { formatBits, qrMatrix, qrSvg, reedSolomon, versionBits } from '../src/qr.ts';

describe('QR codes', () => {
	it('computes the published error-correction codewords', () => {
		// "HELLO WORLD" at 1-M, and the example of ISO 18004 Annex I
		expect(reedSolomon([32, 91, 11, 120, 209, 114, 220, 77, 67, 64, 236, 17, 236, 17, 236, 17], 10)).toEqual([196, 35, 39, 119, 235, 215, 231, 226, 93, 23]);
		expect(reedSolomon([16, 32, 12, 86, 97, 128, 236, 17, 236, 17, 236, 17, 236, 17, 236, 17], 10)).toEqual([165, 36, 212, 193, 237, 54, 199, 135, 44, 85]);
	});

	it('computes the published format and version bits', () => {
		expect([0, 1, 2, 3, 4, 5, 6, 7].map(formatBits)).toEqual([0x5412, 0x5125, 0x5e7c, 0x5b4b, 0x45f9, 0x40ce, 0x4f97, 0x4aa0]);
		expect([7, 8, 9, 10].map(versionBits)).toEqual([0x07c94, 0x085bc, 0x09a99, 0x0a4d3]);
	});

	// A reader written apart from the encoder, with its own tables, so a symbol is checked end to end.
	const tables = {
		total: [26, 44, 70, 100, 134, 172, 196, 242, 292, 346],
		ec: [10, 16, 26, 18, 24, 16, 18, 22, 22, 26],
		blocks: [1, 1, 1, 2, 2, 4, 4, 4, 5, 5],
		align: [[], [6, 18], [6, 22], [6, 26], [6, 30], [6, 34], [6, 22, 38], [6, 24, 42], [6, 26, 46], [6, 28, 50]],
		version: [0x07c94, 0x085bc, 0x09a99, 0x0a4d3],
		format: [0x5412, 0x5125, 0x5e7c, 0x5b4b, 0x45f9, 0x40ce, 0x4f97, 0x4aa0],
	};

	const read = (m: boolean[][]) => {
		const n = m.length;
		const version = (n - 17) / 4;
		const bit = (x: number, y: number) => (m[y][x] ? 1 : 0);

		const first = [[8, 0], [8, 1], [8, 2], [8, 3], [8, 4], [8, 5], [8, 7], [8, 8], [7, 8], [5, 8], [4, 8], [3, 8], [2, 8], [1, 8], [0, 8]];
		const second = Array.from({ length: 15 }, (_, i) => (i < 8 ? [n - 1 - i, 8] : [8, n - 15 + i]));
		const value = (cells: number[][]) => cells.reduce((sum, [x, y], i) => sum | (bit(x, y) << i), 0);
		const format = value(first);
		expect(value(second)).toBe(format);
		const mask = tables.format.indexOf(format);
		expect(mask).toBeGreaterThanOrEqual(0);
		expect(bit(8, n - 8)).toBe(1);

		if (version >= 7) {
			const low = Array.from({ length: 18 }, (_, i) => [n - 11 + (i % 3), Math.floor(i / 3)]);
			expect(value(low)).toBe(tables.version[version - 7]);
			expect(value(low.map(([x, y]) => [y, x]))).toBe(tables.version[version - 7]);
		}

		const centres = tables.align[version - 1];
		const edge = centres.at(-1);
		const isPattern = (x: number, y: number) => {
			if (x === 6 || y === 6) return true;
			if ((x < 9 && y < 9) || (x >= n - 8 && y < 9) || (x < 9 && y >= n - 8)) return true;
			if (version >= 7 && ((x >= n - 11 && y < 6) || (y >= n - 11 && x < 6))) return true;
			return centres.some((cx) =>
				centres.some(
					(cy) =>
						!(cx === 6 && cy === 6) && !(cx === 6 && cy === edge) && !(cx === edge && cy === 6) && Math.abs(x - cx) <= 2 && Math.abs(y - cy) <= 2,
				),
			);
		};
		const masked = [
			(x: number, y: number) => (x + y) % 2 === 0,
			(_: number, y: number) => y % 2 === 0,
			(x: number) => x % 3 === 0,
			(x: number, y: number) => (x + y) % 3 === 0,
			(x: number, y: number) => (Math.floor(y / 2) + Math.floor(x / 3)) % 2 === 0,
			(x: number, y: number) => ((x * y) % 2) + ((x * y) % 3) === 0,
			(x: number, y: number) => (((x * y) % 2) + ((x * y) % 3)) % 2 === 0,
			(x: number, y: number) => (((x + y) % 2) + ((x * y) % 3)) % 2 === 0,
		][mask];

		const bits: number[] = [];
		let up = true;
		for (let right = n - 1; right > 0; right -= 2, up = !up) {
			if (right === 6) right--;
			for (let i = 0; i < n; i++) {
				const y = up ? n - 1 - i : i;
				for (const x of [right, right - 1]) if (!isPattern(x, y)) bits.push(bit(x, y) ^ (masked(x, y) ? 1 : 0));
			}
		}
		const words = Array.from({ length: tables.total[version - 1] }, (_, i) => parseInt(bits.slice(i * 8, i * 8 + 8).join(''), 2));

		const count = tables.blocks[version - 1];
		const ec = tables.ec[version - 1];
		const length = tables.total[version - 1] - count * ec;
		const sizes = Array.from({ length: count }, (_, i) => Math.floor(length / count) + (i >= count - (length % count) ? 1 : 0));
		const blocks = sizes.map(() => [] as number[]);
		let at = 0;
		for (let i = 0; i < Math.max(...sizes); i++) sizes.forEach((size, b) => i < size && blocks[b].push(words[at++]));
		const data = blocks.flat();
		for (let i = 0; i < ec; i++) for (const block of blocks) block.push(words[at++]);

		// every block is a Reed-Solomon codeword: it is zero at each root of the generator
		const times = (a: number, b: number) => {
			let product = 0;
			for (; b; b >>= 1, a = a & 128 ? (a << 1) ^ 0x11d : a << 1) if (b & 1) product ^= a;
			return product;
		};
		for (const block of blocks) {
			for (let k = 0, root = 1; k < ec; k++, root = times(root, 2)) {
				expect(block.reduce((sum, word) => times(sum, root) ^ word, 0)).toBe(0);
			}
		}

		const stream = data.map((word) => word.toString(2).padStart(8, '0')).join('');
		expect(stream.slice(0, 4)).toBe('0100');
		const head = version < 10 ? 12 : 20;
		const size = parseInt(stream.slice(4, head), 2);
		return Buffer.from(Array.from({ length: size }, (_, i) => parseInt(stream.slice(head + i * 8, head + i * 8 + 8), 2))).toString('utf8');
	};

	it('can be read back at every version it supports', () => {
		const cases = [[1, 1], [14, 1], [15, 2], [26, 2], [42, 3], [62, 4], [84, 5], [106, 6], [122, 7], [152, 8], [180, 9], [213, 10]];
		for (const [length, version] of cases) {
			const text = 'brace-cms '.repeat(22).slice(0, length);
			const modules = qrMatrix(text)!;
			expect(modules.length).toBe(17 + 4 * version);
			expect(read(modules)).toBe(text);
		}
		const uri = 'otpauth://totp/brace-cms:j%C3%BCrgen%40example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=brace-cms';
		expect(read(qrMatrix(uri)!)).toBe(uri);
		expect(read(qrMatrix('Юрген')!)).toBe('Юрген');
	});

	it('gives up on text that is too long', () => {
		expect(qrMatrix('x'.repeat(214))).toBeNull();
		expect(qrSvg('x'.repeat(214))).toBeNull();
		expect(qrSvg('x')).toMatch(/^<svg/);
	});
});
