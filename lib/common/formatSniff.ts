import type { ParserType } from '../type.js';

/**
 * The single vocabulary for container recognition shared by the read and
 * write paths.
 *
 * The reader selects a parser from the signature family (`ParserType`) and
 * each parser reports its own `format.container`. The writer used to keep a
 * second, private name table in `write/core/detect.ts`; adding a container
 * then meant editing two places and the two sides could answer different
 * names for the same bytes. This table is the one judgment both paths ask:
 *
 * - `MediaFileType.detectMediaSignature` recognizes the signature family.
 * - `write/core/detect.ts` resolves that family through
 *   {@link resolveDetectedContainer} and returns the canonical answer.
 * - `check-sniff.mjs` probes the write path through `detectFormat`, so the
 *   printed name is the same name the reader reports for the container.
 *
 * The four containers added here use the exact `format.container` family
 * names the readers expose: AIFF, CAF, DSF and Matroska. The lower-case
 * tokens for the already writable containers are the writer dispatch keys
 * consumed by `write/core/shared.ts` and the write result contract.
 */
export type ContainerFormat =
  // Containers with a tag writer today; the tokens double as dispatch keys.
  | 'flac'
  | 'id3'
  | 'mp3'
  | 'aac'
  | 'wav'
  | 'mp4'
  | 'ogg'
  | 'ape'
  | 'wv'
  | 'mpc'
  | 'asf'
  // Recognized with the reader's own container name; tag writing for these
  // is intentionally not implemented in this change.
  | 'AIFF'
  | 'CAF'
  | 'DSF'
  | 'DSDIFF'
  | 'Matroska'
  // No recognizable media container (or cover art / unsupported brand).
  | 'unknown';

/**
 * Signature families (`ParserType` from the shared byte detector) mapped to
 * the one canonical container answer the write sniff returns.
 *
 * `id3v2` is handled by the ID3v2 walk in `detectFormat` (it may be a
 * leading tag before another container), and `ape-tag` (a leading APEv2 tag
 * preamble) keeps the historical fallback to the surrounding context.
 */
const CONTAINER_BY_PARSER_TYPE: Partial<Record<ParserType, ContainerFormat>> = {
  id3v2: 'id3',
  mpeg: 'mp3',
  adts: 'aac',
  riff: 'wav',
  apev2: 'ape',
  wavpack: 'wv',
  musepack: 'mpc',
  mp4: 'mp4',
  flac: 'flac',
  ogg: 'ogg',
  asf: 'asf',
  aiff: 'AIFF',
  caf: 'CAF',
  dsf: 'DSF',
  dsdiff: 'DSDIFF',
  matroska: 'Matroska'
};

/**
 * Containers the sniff recognizes by their reader-facing name but which have
 * no tag writer yet. `buildUpdate` rejects them explicitly instead of
 * falling through to the ID3v2 writer.
 */
export const RECOGNIZED_BUT_NOT_WRITABLE: readonly ContainerFormat[] = ['AIFF', 'CAF', 'DSF', 'DSDIFF', 'Matroska'];

export function isRecognizedButNotWritable(format: ContainerFormat): boolean {
  return RECOGNIZED_BUT_NOT_WRITABLE.includes(format);
}

/** Canonical container name for a detected signature family, or `undefined` when the family has no dedicated answer. */
export function containerFormatForParserType(parserType: ParserType): ContainerFormat | undefined {
  return CONTAINER_BY_PARSER_TYPE[parserType];
}

/**
 * Resolve the final sniff answer after the bounded header walk.
 *
 * @param parserType Signature family found at the current offset, if any.
 * @param hasLeadingId3 Whether a leading ID3v2 tag was skipped while walking.
 */
export function resolveDetectedContainer(parserType: ParserType | undefined, hasLeadingId3: boolean): ContainerFormat {
  if (parserType !== undefined) {
    const mapped = containerFormatForParserType(parserType);
    if (mapped !== undefined) {
      return mapped;
    }
  }
  // A leading ID3v2 tag means the ID3 writer gets to validate the payload,
  // even when the following header is inconclusive.
  return hasLeadingId3 ? 'id3' : 'unknown';
}
