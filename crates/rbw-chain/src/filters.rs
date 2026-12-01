//! The basic filters of blocks (`spec/04` CS-042).

use rbw_chainlink::{BasicFilter, BlockFilter, BlockHash};
use rbw_nodelink::{NodeError, Params, Request, Urgency};

use crate::error::ChainError;
use crate::query::{Chain, INVALID_ADDRESS_OR_KEY, MISC, hex_text, value_of};

/// The index's name, which is Core's.
const INDEX: &str = "basic block filter index";

/// A filter; `None` when the node has none of the block, or not yet (`rbitcoin:crates/rbitcoin-rpc/src/methods/chain.rs:1246-1264`).
fn filter_result(
    answer: Result<Vec<u8>, NodeError>,
    block: &BlockHash,
) -> Result<Option<BasicFilter>, ChainError> {
    const METHOD: &str = "getblockfilter";
    let json = match answer {
        Ok(json) => json,
        Err(error) if matches!(error.code(), INVALID_ADDRESS_OR_KEY | MISC) => return Ok(None),
        Err(error) => return Err(rbw_nodelink::LinkError::Node(error).into()),
    };
    let value = value_of(METHOD, &json)?;
    let filter = value.find_value("filter").get_str().ok();
    filter
        .and_then(hex_text)
        .and_then(|bytes| BasicFilter::checked(bytes, block))
        .map(Some)
        .ok_or(ChainError::Malformed(METHOD))
}

impl Chain {
    /// Whether the node has the index of basic filters (`getindexinfo`), done with every block or not.
    pub fn has_filters(&self, urgency: Urgency) -> Result<bool, ChainError> {
        const METHOD: &str = "getindexinfo";
        let request = Request::read(METHOD, Params::new().text(INDEX));
        let value = value_of(METHOD, &self.call(&request, urgency)?)?;
        if !value.is_object() {
            return Err(ChainError::Malformed(METHOD));
        }
        Ok(!value.find_value(INDEX).is_null())
    }

    /// The filters of a block and of those that follow it on the active chain, `count` in all at most, and no more than
    /// [`rbw_nodelink::Limits::batch_max`]. During a reorg some can be of one branch and some of the other: each says which
    /// block it is of.
    pub fn filters(
        &self,
        first: &BlockHash,
        count: u32,
        urgency: Urgency,
    ) -> Result<Vec<BlockFilter>, ChainError> {
        let Some(header) = self.header(first, urgency)? else {
            return Ok(Vec::new());
        };
        let mut blocks = vec![*first];
        if let Some(height) = header.height.filter(|_| header.is_active()) {
            let end = height.saturating_add(count);
            let rest = height.saturating_add(1)..end;
            if !rest.is_empty() {
                blocks.extend(
                    self.hashes_at(rest, urgency)?
                        .into_iter()
                        .map_while(|it| it),
                );
            }
        }
        let requests: Vec<Request> = blocks
            .iter()
            .map(|block| Request::read("getblockfilter", Params::new().text(&block.to_hex())))
            .collect();
        self.link()
            .batch(&requests, urgency)?
            .into_iter()
            .zip(blocks)
            .map(|(answer, block)| {
                let filter = filter_result(answer, &block)?;
                Ok(BlockFilter { block, filter })
            })
            .collect()
    }
}
