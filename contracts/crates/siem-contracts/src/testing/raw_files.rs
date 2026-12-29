use borsh::{BorshDeserialize, BorshSerialize};

use crate::raw_object::{MAGIC, RawRecord};

#[derive(BorshSerialize, BorshDeserialize)]
struct FramedObject {
    magic: [u8; 8],
    records: Vec<RawRecord>,
}

/// Packs records as the batcher does, for tests that begin with a raw file.
pub fn pack(records: &[RawRecord]) -> Vec<u8> {
    let object = FramedObject {
        magic: MAGIC,
        records: records.to_vec(),
    };
    borsh::to_vec(&object).expect("a test has few records")
}

/// None if the bytes are not exactly what [`pack`] gives for some records.
pub fn unpack(framed: &[u8]) -> Option<Vec<RawRecord>> {
    let object: FramedObject = borsh::from_slice(framed).ok()?;
    (object.magic == MAGIC).then_some(object.records)
}
