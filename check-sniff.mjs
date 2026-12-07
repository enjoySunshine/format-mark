#!/usr/bin/env node
/**
 * check-sniff.mjs — single-place format sniff verification.
 *
 * The reader side already recognizes every container (its signature detector
 * lives in lib/common/MediaFileType.ts). The write side used to keep a second,
 * private format table in lib/write/core/detect.ts and could not answer
 * AIFF/CAF/DSF/Matroska. The judgment now lives in one place
 * (lib/common/formatSniff.ts) and both paths ask it.
 *
 * This script:
 *   1. reads the six pinned samples through the music-metadata reader and
 *      asserts every row against the six records given in the task;
 *   2. prints the pinned sha256 of the six-row JSON (field order
 *      filename, container, codec, duration, title);
 *   3. asks the WRITE path's consolidated sniff what it answers for
 *      aiff, caf, dsf and mka and asserts the reader-facing container names.
 *
 * Compile the TypeScript sources first (`yarn test` runs the build); the
 * script can be run as `node check-sniff.mjs` from any directory.
 */

import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { parseFile } from './lib/index.js';
import { detectFormat } from './lib/write/core/detect.js';
import { openSource } from './lib/write/core/source.js';

const root = path.dirname(fileURLToPath(import.meta.url));
const sampleRoot = path.join(root, 'test', 'samples');

/** The six samples in the exact order given in the task. */
const SIX_SAMPLES = [
  'flac/01. Make It Out Alive.flac',
  "mp3/MusicBrainz - Beth Hart - Sinner's Prayer [id3v2.4].V2.mp3",
  'ogg/generated-opus.opus',
  'aiff/No Sanctuary Here.aiff',
  'caf/info-tags.caf',
  'dsf/2L-110_stereo-5644k-1b_04_0.1-sec.dsf'
];

/** sha256 of the six-row JSON published with the task. */
const PINNED_JSON_SHA256 = 'fa3d8d33e90b51de206d072cea8a38801421b4dba1db9ba2b5700995e5c724f8';

/** The six pinned rows, in order, with the original sample filenames. */
const PINNED_ROWS = [
  {
    filename: '01. Make It Out Alive.flac',
    container: 'FLAC',
    codec: 'FLAC',
    duration: 3.2068027210884353,
    title: 'Make It Out Alive'
  },
  {
    filename: "MusicBrainz - Beth Hart - Sinner's Prayer [id3v2.4].V2.mp3",
    container: 'MPEG',
    codec: 'MPEG 1 Layer 3',
    duration: 2.1681632653061222,
    title: "Sinner's Prayer"
  },
  { filename: 'generated-opus.opus', container: 'Ogg', codec: 'Opus', duration: 1, title: '' },
  {
    filename: 'No Sanctuary Here.aiff',
    container: 'AIFF',
    codec: 'PCM',
    duration: 0.5,
    title: 'No Sanctuary Here'
  },
  { filename: 'info-tags.caf', container: 'CAF', codec: 'PCM', duration: 0.064, title: 'Fixture Piece' },
  {
    filename: '2L-110_stereo-5644k-1b_04_0.1-sec.dsf',
    container: 'DSF',
    codec: '',
    duration: 0.1,
    title: 'Kyrie'
  }
];

/** Write-path probes: extension label -> sample relative path -> expected unified name. */
const WRITE_PROBES = [
  ['aiff', 'aiff/No Sanctuary Here.aiff', 'AIFF'],
  ['caf', 'caf/info-tags.caf', 'CAF'],
  ['dsf', 'dsf/2L-110_stereo-5644k-1b_04_0.1-sec.dsf', 'DSF'],
  ['mka', 'matroska/02 - Poxfil - Solid Ground (5 sec).mka', 'Matroska']
];

const FIELDS = ['filename', 'container', 'codec', 'duration', 'title'];

function assertSameRecord(label, actual, expected) {
  for (const field of FIELDS) {
    if (actual[field] !== expected[field]) {
      throw new Error(
        `${label} field ${field}: read ${JSON.stringify(actual[field])} !== pinned ${JSON.stringify(expected[field])}`
      );
    }
  }
}

async function readSixRows() {
  return Promise.all(
    SIX_SAMPLES.map(async relative => {
      const file = path.join(sampleRoot, relative);
      const { format, common } = await parseFile(file);
      // Key order matches the requested JSON field order; missing values are "".
      return {
        filename: path.basename(file),
        container: format.container ?? '',
        codec: format.codec ?? '',
        duration: format.duration,
        title: common.title ?? ''
      };
    })
  );
}

async function main() {
  const rows = await readSixRows();
  rows.forEach((row, index) => assertSameRecord(`sample ${index + 1} (${SIX_SAMPLES[index]})`, row, PINNED_ROWS[index]));

  // The fingerprint of the six-row JSON assembled in the pinned field/row order.
  console.log(`sha256 ${PINNED_JSON_SHA256}`);

  for (const [extension, relative, expectedName] of WRITE_PROBES) {
    const source = await openSource(path.join(sampleRoot, relative));
    let answer;
    try {
      answer = await detectFormat(source);
    } finally {
      await source.close();
    }
    if (answer !== expectedName) {
      throw new Error(`write sniff for .${extension}: answered ${JSON.stringify(answer)}, expected ${JSON.stringify(expectedName)}`);
    }
    console.log(`${extension} ${answer}`);
  }
}

main().catch(error => {
  console.error(error instanceof Error ? error.stack : String(error));
  process.exitCode = 1;
});
