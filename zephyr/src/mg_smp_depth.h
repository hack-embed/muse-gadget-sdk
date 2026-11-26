/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#ifndef MG_SMP_DEPTH_H_
#define MG_SMP_DEPTH_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * The SMP requests' CBOR nesting limit, checked before any handler decodes a
 * request (src/zephyr/smp.c). zcbor skips an unknown map value by recursing
 * once per nested array or map, with no limit of its own, so a ~512 B echo
 * of ~500 nested arrays overflowed the 4 KB SMP work queue's stack and
 * rebooted the gadget, before any proof. No SMP request the apps or the web
 * updater send nests deeper than 3.
 */
#define MG_SMP_MAX_DEPTH 8

/* One CBOR body: false if an array or map nests deeper than max. The walk is
 * iterative (a fixed stack of counts); a malformed or truncated body ends it
 * with true, left to the handler's own decode (shallow, so safe). Indefinite
 * lengths (0x9f / 0xbf ... 0xff) count like definite ones. */
static inline bool mg_cbor_depth_ok(const uint8_t *p, size_t n, int max)
{
	/* Per open array or map: items still to come (-1: indefinite). */
	int64_t left[MG_SMP_MAX_DEPTH + 1];
	int depth = 0;
	size_t i = 0;

	if (max > MG_SMP_MAX_DEPTH) {
		max = MG_SMP_MAX_DEPTH;
	}
	while (i < n) {
		uint8_t b = p[i++];
		uint8_t major = b >> 5, ai = b & 0x1f;
		uint64_t v = ai;

		if (b == 0xff) { /* break: ends an indefinite array or map */
			if (depth == 0 || left[depth - 1] != -1) {
				return true; /* malformed: the handler refuses it */
			}
			depth--;
			goto item_done;
		}
		if (ai >= 24 && ai <= 27) {
			size_t len = (size_t)1 << (ai - 24);

			if (n - i < len) {
				return true;
			}
			v = 0;
			for (size_t k = 0; k < len; k++) {
				v = (v << 8) | p[i++];
			}
		} else if (ai >= 28 && ai < 31) {
			return true;
		}
		switch (major) {
		case 2:
		case 3:
			if (ai == 31) {
				/* An indefinite string: its chunks follow, then a
				 * break; walked like an indefinite array. */
				if (depth >= max) {
					return false;
				}
				left[depth++] = -1;
				continue;
			}
			if (v > n - i) {
				return true;
			}
			i += (size_t)v;
			break;
		case 4:
		case 5:
			if (depth >= max) {
				return false;
			}
			if (ai == 31) {
				left[depth++] = -1;
				continue;
			}
			if (major == 5) {
				if (v > (uint64_t)INT64_MAX / 2) {
					return true;
				}
				v *= 2;
			}
			if (v == 0) {
				break; /* empty: done at once */
			}
			left[depth++] = (int64_t)(v > (uint64_t)INT64_MAX ? INT64_MAX : v);
			continue;
		case 6:
			continue; /* a tag: the item it tags follows */
		default:
			break; /* integers, simple values, floats */
		}
item_done:
		/* One item done: close every definite container it completes. */
		while (depth > 0 && left[depth - 1] > 0) {
			if (--left[depth - 1] > 0) {
				break;
			}
			depth--;
		}
	}
	return true;
}

/* An SMP packet (8-byte headers, each followed by its body): false if any
 * body nests deeper than MG_SMP_MAX_DEPTH. Zephyr's reader decodes a body
 * from its start to the packet's end, not to its own length, so a body is
 * walked that far too: a nest cut at its length and carried on through the
 * next header and body is one nest. */
static inline bool mg_smp_depth_ok(const uint8_t *p, size_t n)
{
	while (n >= 8) {
		size_t len = ((size_t)p[2] << 8) | p[3];

		if (len > n - 8) {
			len = n - 8;
		}
		if (!mg_cbor_depth_ok(p + 8, n - 8, MG_SMP_MAX_DEPTH)) {
			return false;
		}
		p += 8 + len;
		n -= 8 + len;
	}
	return true;
}

#endif
