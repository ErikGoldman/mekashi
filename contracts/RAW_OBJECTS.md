# Raw objects

A raw object is one immutable file with a batch of request bodies, exactly as senders posted them.
Ingest writes it under `raw/`, and Parsers read it, today or in a replay years later.

## From records to a stored file

1. Ingest turns each `Envelope` into a record: a header and the body bytes. A body under `inbox/` is
   read and decompressed first, so a raw object never depends on another file.
2. The `batcher` program (V22) joins the records into one framed object.
3. Rust compresses it as one Zstandard frame.
4. Ingest writes it to `raw/{source_id}/{YYYY-MM-DD}/{raw_object_id}.zst`, with the UTC day
   of its newest `received_at`, and then sends a `RawObjectRef`. Its `sha256` is the digest of the compressed bytes.

A reader goes the other way. It checks the digest before it decompresses, and the record count after.

## Framed object

All integers are unsigned, 32 bits, little-endian.

| Bytes | Content |
| --- | --- |
| 8 | `SIEMRAW1`. The digit is the format version |
| 4 | Number of records |
| For each record | |
| 4 | Header length |
| ... | Header: an `EnvelopeHeader` as UTF-8 JSON |
| 4 | Body length |
| ... | Body: the original bytes |

Nothing follows the last record. A framed object is at most 64 MiB, so Ingest starts a new one before
that. A record's `record_index` is its position, from zero.

## What detects damage

| Damage | Found by |
| --- | --- |
| A missing, extra or changed byte in the stored file | The digest in the `RawObjectRef` |
| Framed bytes that are cut off, have bytes left over, or have wrong lengths | The `parse_worker` program (V23) |
| A changed byte inside a header or body, when no digest is available | Nothing. V23 cannot see it |

V22 and V23 use one proved format: a file can be unpacked only if packing some records gives these bytes,
and then unpacking gives those records. Readers must always check the digest too.

## Why the body is not base64

A queue message carries the body as base64, because it is JSON. In a raw object that would make the
compressed file about 35% larger, measured on 20,000 made-up CloudTrail records with Zstandard level 3.

`fixtures/golden/*/raw_object.framed` and `raw_object.zst` are examples.
`siem_contracts::raw_object` has the code for everything except the framing.
`testing::pack` and `testing::unpack` do the framing in tests.
