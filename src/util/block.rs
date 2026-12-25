use crate::chain::{BlockHash, BlockHeader};
use crate::errors::*;
use crate::new_index::BlockEntry;

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::iter::FromIterator;
use std::slice;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime as DateTime;

const MTP_SPAN: usize = 11;

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct BlockId {
    pub height: usize,
    pub hash: BlockHash,
    pub time: u32,
}

impl From<&HeaderEntry> for BlockId {
    fn from(header: &HeaderEntry) -> Self {
        BlockId {
            height: header.height(),
            hash: *header.hash(),
            time: header.header().time,
        }
    }
}

#[derive(Eq, PartialEq, Clone)]
pub struct HeaderEntry {
    height: usize,
    hash: BlockHash,
    header: BlockHeader,
}

impl HeaderEntry {
    pub fn hash(&self) -> &BlockHash {
        &self.hash
    }

    pub fn header(&self) -> &BlockHeader {
        &self.header
    }

    pub fn height(&self) -> usize {
        self.height
    }
}

impl fmt::Debug for HeaderEntry {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let last_block_time = DateTime::from_unix_timestamp(self.header().time as i64).unwrap();
        write!(
            f,
            "hash={} height={} @ {}",
            self.hash(),
            self.height(),
            last_block_time.format(&Rfc3339).unwrap(),
        )
    }
}

/// Mainnet heights whose coinbase transaction also exists in another block (BIP 30).
/// Their txid alone doesn't tell the two blocks apart.
const DUPLICATE_COINBASE_HEIGHTS: [usize; 4] = [91_722, 91_812, 91_842, 91_880];

/// Heights at which the index may hold rows of a block outside the best chain.
enum ContestedHeights {
    Known(HashSet<usize>),
    /// The index holds a block whose height can't be told, so any height may be affected.
    Unknown,
}

pub struct HeaderList {
    headers: Vec<HeaderEntry>,
    heights: HashMap<BlockHash, usize>,
    tip: BlockHash,
    contested: ContestedHeights,
}

impl HeaderList {
    pub fn empty() -> HeaderList {
        HeaderList {
            headers: vec![],
            heights: HashMap::new(),
            tip: BlockHash::default(),
            contested: ContestedHeights::Known(DUPLICATE_COINBASE_HEIGHTS.into()),
        }
    }

    pub fn new(
        mut headers_map: HashMap<BlockHash, BlockHeader>,
        tip_hash: BlockHash,
    ) -> HeaderList {
        trace!(
            "processing {} headers, tip at {:?}",
            headers_map.len(),
            tip_hash
        );

        let mut blockhash = tip_hash;
        let mut headers_chain: Vec<BlockHeader> = vec![];
        let null_hash = BlockHash::default();

        while blockhash != null_hash {
            let header = headers_map.remove(&blockhash).unwrap_or_else(|| {
                panic!(
                    "missing expected blockhash in headers map: {:?}, pointed from: {:?}",
                    blockhash,
                    headers_chain.last().map(|h| h.block_hash())
                )
            });
            blockhash = header.prev_blockhash;
            headers_chain.push(header);
        }
        headers_chain.reverse();

        trace!(
            "{} chained headers ({} orphan blocks left)",
            headers_chain.len(),
            headers_map.len()
        );

        let mut headers = HeaderList::empty();
        headers.apply(headers.order(headers_chain));
        headers.contest_leftovers(&headers_map);
        headers
    }

    /// Contest the height of every stored header that is not part of the best chain.
    /// Such blocks remain after an interrupted update or rollback.
    fn contest_leftovers(&mut self, leftovers: &HashMap<BlockHash, BlockHeader>) {
        for header in leftovers.values() {
            let mut above_parent = 1;
            let mut parent = header.prev_blockhash;
            let height = loop {
                if let Some(height) = self.heights.get(&parent) {
                    break Some(height + above_parent);
                }
                match leftovers.get(&parent) {
                    Some(header) => parent = header.prev_blockhash,
                    // Another genesis block, or a header whose parent is missing.
                    None => break None,
                }
                above_parent += 1;
            };
            match height {
                Some(height) => self.contest(height),
                None => self.contest_all(),
            }
        }
    }

    fn contest(&mut self, height: usize) {
        if let ContestedHeights::Known(heights) = &mut self.contested {
            heights.insert(height);
        }
    }

    /// Stop trusting heights: the index holds rows of a block without a known height.
    pub fn contest_all(&mut self) {
        warn!("blocks of unknown height in the index, confirmations are looked up one by one");
        self.contested = ContestedHeights::Unknown;
    }

    /// Whether the best chain's block is the only one the index ever held at this
    /// height. A history row at such a height is confirmed by that block.
    pub fn is_uncontested(&self, height: usize) -> bool {
        match &self.contested {
            ContestedHeights::Known(heights) => !heights.contains(&height),
            ContestedHeights::Unknown => false,
        }
    }

    pub fn order(&self, new_headers: Vec<BlockHeader>) -> Vec<HeaderEntry> {
        // header[i] -> header[i-1] (i.e. header.last() is the tip)
        struct HashedHeader {
            blockhash: BlockHash,
            header: BlockHeader,
        }
        let hashed_headers =
            Vec::<HashedHeader>::from_iter(new_headers.into_iter().map(|header| HashedHeader {
                blockhash: header.block_hash(),
                header,
            }));
        for i in 1..hashed_headers.len() {
            assert_eq!(
                hashed_headers[i].header.prev_blockhash,
                hashed_headers[i - 1].blockhash
            );
        }
        let prev_blockhash = match hashed_headers.first() {
            Some(h) => h.header.prev_blockhash,
            None => return vec![], // hashed_headers is empty
        };
        let null_hash = BlockHash::default();
        let new_height: usize = if prev_blockhash == null_hash {
            0
        } else {
            self.header_by_blockhash(&prev_blockhash)
                .unwrap_or_else(|| panic!("{} is not part of the blockchain", prev_blockhash))
                .height()
                + 1
        };
        (new_height..)
            .zip(hashed_headers)
            .map(|(height, hashed_header)| HeaderEntry {
                height,
                hash: hashed_header.blockhash,
                header: hashed_header.header,
            })
            .collect()
    }

    /// Returns any rolled back blocks in order from old tip first and first block in the fork is last
    /// It also returns the blockhash of the post-rollback tip.
    pub fn apply(
        &mut self,
        new_headers: Vec<HeaderEntry>,
    ) -> (Vec<HeaderEntry>, Option<BlockHash>) {
        // new_headers[i] -> new_headers[i - 1] (i.e. new_headers.last() is the tip)
        for i in 1..new_headers.len() {
            assert_eq!(new_headers[i - 1].height() + 1, new_headers[i].height());
            assert_eq!(
                *new_headers[i - 1].hash(),
                new_headers[i].header().prev_blockhash
            );
        }
        let new_height = match new_headers.first() {
            Some(entry) => {
                let height = entry.height();
                let expected_prev_blockhash = if height > 0 {
                    *self.headers[height - 1].hash()
                } else {
                    BlockHash::default()
                };
                assert_eq!(entry.header().prev_blockhash, expected_prev_blockhash);
                height
            }
            None => return (vec![], None),
        };
        debug!(
            "applying {} new headers from height {}",
            new_headers.len(),
            new_height
        );
        let mut removed = self.headers.split_off(new_height); // keep [0..new_height) entries

        // If we reorged, we should return the last blockhash before adding the new chain's blockheaders.
        let reorged_tip = if !removed.is_empty() {
            self.headers.last().map(|be| be.hash()).cloned()
        } else {
            None
        };

        for new_header in new_headers {
            let height = new_header.height();
            assert_eq!(height, self.headers.len());
            self.tip = *new_header.hash();
            self.headers.push(new_header);
            self.heights.insert(self.tip, height);
        }
        // The removed blocks' rows are deleted only after this, so their heights
        // must be contested before anyone can read the new headers.
        for header in &removed {
            self.contest(header.height());
        }
        removed.reverse();
        (removed, reorged_tip)
    }

    pub fn header_by_blockhash(&self, blockhash: &BlockHash) -> Option<&HeaderEntry> {
        let height = self.heights.get(blockhash)?;
        let header = self.headers.get(*height)?;
        if *blockhash == *header.hash() {
            Some(header)
        } else {
            None
        }
    }

    /// The height of a block in this chain, if it is not the tip.
    pub fn height_below_tip(&self, blockhash: &BlockHash) -> Option<usize> {
        self.header_by_blockhash(blockhash)
            .map(HeaderEntry::height)
            .filter(|height| height + 1 < self.headers.len())
    }

    pub fn header_by_height(&self, height: usize) -> Option<&HeaderEntry> {
        self.headers.get(height).inspect(|entry| {
            assert_eq!(entry.height(), height);
        })
    }

    pub fn equals(&self, other: &HeaderList) -> bool {
        self.headers.last() == other.headers.last()
    }

    pub fn tip(&self) -> &BlockHash {
        assert_eq!(
            self.tip,
            self.headers.last().map(|h| *h.hash()).unwrap_or_default()
        );
        &self.tip
    }

    pub fn len(&self) -> usize {
        self.headers.len()
    }

    pub fn is_empty(&self) -> bool {
        self.headers.is_empty()
    }

    pub fn iter(&self) -> slice::Iter<'_, HeaderEntry> {
        self.headers.iter()
    }

    /// Get the Median Time Past
    pub fn get_mtp(&self, height: usize) -> u32 {
        // Use the timestamp as the mtp of the genesis block.
        // Matches bitcoind's behaviour: bitcoin-cli getblock `bitcoin-cli getblockhash 0` | jq '.time == .mediantime'
        if height == 0 {
            self.headers.first().unwrap().header.time
        } else if height > self.len() - 1 {
            0
        } else {
            let mut timestamps = (height.saturating_sub(MTP_SPAN - 1)..=height)
                .map(|p_height| self.headers.get(p_height).unwrap().header.time)
                .collect::<Vec<_>>();
            timestamps.sort_unstable();
            timestamps[timestamps.len() / 2]
        }
    }
}

#[derive(Serialize, Deserialize)]
pub struct BlockStatus {
    pub in_best_chain: bool,
    pub height: Option<usize>,
    pub next_best: Option<BlockHash>,
}

impl BlockStatus {
    pub fn confirmed(height: usize, next_best: Option<BlockHash>) -> BlockStatus {
        BlockStatus {
            in_best_chain: true,
            height: Some(height),
            next_best,
        }
    }

    pub fn orphaned() -> BlockStatus {
        BlockStatus {
            in_best_chain: false,
            height: None,
            next_best: None,
        }
    }
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct BlockMeta {
    #[serde(alias = "nTx")]
    pub tx_count: u32,
    pub size: u32,
    pub weight: u32,
}

pub struct BlockHeaderMeta {
    pub header_entry: HeaderEntry,
    pub meta: BlockMeta,
    pub mtp: u32,
}

impl From<&BlockEntry> for BlockMeta {
    fn from(b: &BlockEntry) -> BlockMeta {
        BlockMeta {
            tx_count: b.block.txdata.len() as u32,
            weight: b.block.weight() as u32,
            size: b.size,
        }
    }
}

impl BlockMeta {
    pub fn parse_getblock(val: ::serde_json::Value) -> Result<BlockMeta> {
        Ok(BlockMeta {
            tx_count: val
                .get("nTx")
                .chain_err(|| "missing nTx")?
                .as_f64()
                .chain_err(|| "nTx not a number")? as u32,
            size: val
                .get("size")
                .chain_err(|| "missing size")?
                .as_f64()
                .chain_err(|| "size not a number")? as u32,
            weight: val
                .get("weight")
                .chain_err(|| "missing weight")?
                .as_f64()
                .chain_err(|| "weight not a number")? as u32,
        })
    }
}

#[cfg(all(test, not(feature = "liquid")))]
mod tests {
    use super::*;

    /// Headers on top of `parent`; `fork` keeps the hashes of two branches apart.
    fn chain(parent: BlockHash, length: u32, fork: u32) -> Vec<BlockHeader> {
        let mut prev_blockhash = parent;
        (0..length)
            .map(|nonce| {
                let header = BlockHeader {
                    version: 1,
                    prev_blockhash,
                    merkle_root: Default::default(),
                    time: fork,
                    bits: 0,
                    nonce,
                };
                prev_blockhash = header.block_hash();
                header
            })
            .collect()
    }

    fn by_hash<'a>(
        headers: impl IntoIterator<Item = &'a BlockHeader>,
    ) -> HashMap<BlockHash, BlockHeader> {
        headers.into_iter().map(|h| (h.block_hash(), *h)).collect()
    }

    fn contested(list: &HeaderList, heights: std::ops::Range<usize>) -> Vec<usize> {
        heights.filter(|h| !list.is_uncontested(*h)).collect()
    }

    #[test]
    fn heights_of_a_single_chain_are_uncontested() {
        let main = chain(BlockHash::default(), 6, 0);
        let mut list = HeaderList::new(by_hash(&main[..4]), main[3].block_hash());
        assert!(contested(&list, 0..10).is_empty());

        list.apply(list.order(main[4..].to_vec()));
        assert!(contested(&list, 0..10).is_empty());
    }

    #[test]
    fn coinbases_that_exist_twice_are_contested() {
        let list = HeaderList::empty();
        assert_eq!(
            contested(&list, 91_000..92_000),
            DUPLICATE_COINBASE_HEIGHTS.to_vec()
        );
    }

    #[test]
    fn only_blocks_under_the_tip_are_below_it() {
        let main = chain(BlockHash::default(), 6, 0);
        let fork = chain(main[3].block_hash(), 3, 1);
        let mut list = HeaderList::new(by_hash(&main), main[5].block_hash());
        assert_eq!(list.height_below_tip(&main[4].block_hash()), Some(4));
        assert_eq!(list.height_below_tip(&main[5].block_hash()), None);
        assert_eq!(list.height_below_tip(&fork[0].block_hash()), None);

        // a replaced block is not in the chain any more
        list.apply(list.order(fork));
        assert_eq!(list.height_below_tip(&main[4].block_hash()), None);
        assert_eq!(list.height_below_tip(&main[3].block_hash()), Some(3));
    }

    #[test]
    fn a_reorg_contests_the_replaced_heights() {
        let main = chain(BlockHash::default(), 6, 0);
        let fork = chain(main[3].block_hash(), 4, 1);
        let mut list = HeaderList::new(by_hash(&main), main[5].block_hash());

        let (removed, _) = list.apply(list.order(fork.clone()));
        assert_eq!(removed.len(), 2);
        assert_eq!(list.tip(), &fork[3].block_hash());
        assert_eq!(contested(&list, 0..10), [4, 5]);
    }

    #[test]
    fn stored_headers_outside_the_best_chain_contest_their_heights() {
        let main = chain(BlockHash::default(), 6, 0);
        let stale = chain(main[2].block_hash(), 2, 1);
        let ahead = chain(main[5].block_hash(), 2, 2);
        let stored = by_hash(main.iter().chain(&stale).chain(&ahead));

        let list = HeaderList::new(stored, main[5].block_hash());
        assert_eq!(contested(&list, 0..10), [3, 4, 6, 7]);
    }

    #[test]
    fn a_header_without_a_parent_contests_every_height() {
        let main = chain(BlockHash::default(), 3, 0);
        let detached = chain(main[2].block_hash(), 2, 1);
        let stored = by_hash(main.iter().chain(&detached[1..]));

        // detached[0] is missing, so the height of detached[1] can't be told.
        let list = HeaderList::new(stored, main[2].block_hash());
        assert_eq!(contested(&list, 0..5), [0, 1, 2, 3, 4]);
    }

    #[test]
    fn a_reorg_keeps_every_height_contested_once_unknown() {
        let main = chain(BlockHash::default(), 4, 0);
        let mut list = HeaderList::new(by_hash(&main), main[3].block_hash());
        list.contest_all();
        list.apply(list.order(chain(main[2].block_hash(), 2, 1)));
        assert_eq!(contested(&list, 0..5), [0, 1, 2, 3, 4]);
    }
}
