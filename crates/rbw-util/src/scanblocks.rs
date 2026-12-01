//! `scanblocks` (`core:src/rpc/blockchain.cpp:2568-2759`).

use rbw_chainlink::{ChainSource, FILTERS_MAX, QueryError};
use rbw_json::Value;
use rbw_rpc_model::{RpcError, RpcErrorCode};
use rbw_rpc_util::{get_error, put, type_error};

use crate::rpc::{Util, query_error, text};

fn error(code: RpcErrorCode, message: &str) -> RpcError {
    RpcError::new(code, message)
}

fn misc(message: &str) -> RpcError {
    error(RpcErrorCode::MiscError, message)
}

impl<C: ChainSource> Util<C> {
    /// `scanblocks`.
    pub(crate) fn scan_blocks(&self, params: &Value) -> Result<Value, RpcError> {
        match text(params, 0)? {
            "status" => Ok(self.filter_scans.progress().map_or_else(
                Value::default,
                |(progress, height)| {
                    let mut result = Value::object();
                    put(&mut result, "progress", Value::uint(progress.into()));
                    put(&mut result, "current_height", Value::uint(height.into()));
                    result
                },
            )),
            "abort" => Ok(Value::bool(self.filter_scans.abort())),
            "start" => {
                let Some(_reservation) = self.filter_scans.reserve() else {
                    return Err(error(
                        RpcErrorCode::InvalidParameter,
                        "Scan already in progress, use action \"abort\" or \"status\"",
                    ));
                };
                self.start_filter_scan(params)
            }
            action => Err(error(
                RpcErrorCode::InvalidParameter,
                &format!("Invalid action '{action}'"),
            )),
        }
    }

    /// The height that an argument names, if the active chain has it.
    fn height_of(&self, value: &Value) -> Result<Option<u32>, RpcError> {
        let Ok(height) = u32::try_from(value.get_int::<i32>().map_err(get_error)?) else {
            return Ok(None);
        };
        let there = self.chain.hash_at(height).map_err(query_error)?.is_some();
        Ok(there.then_some(height))
    }

    fn start_filter_scan(&self, params: &Value) -> Result<Value, RpcError> {
        let objects = params.at(1);
        if objects.is_null() {
            return Err(misc(
                "scanobjects argument is required for the start action",
            ));
        }
        let filter_type = params.at(4);
        if !filter_type.is_null() && filter_type.get_str().map_err(get_error)? != "basic" {
            return Err(error(
                RpcErrorCode::InvalidAddressOrKey,
                "Unknown filtertype",
            ));
        }
        let options = params.at(5);
        let check = options.exists("filter_false_positives")
            && options
                .find_value("filter_false_positives")
                .get_bool()
                .map_err(type_error)?;
        if !self.chain.has_filters().map_err(query_error)? {
            return Err(misc("Index is not enabled for filtertype basic"));
        }

        let start = match params.at(2) {
            value if value.is_null() => 0,
            value => self
                .height_of(value)?
                .ok_or_else(|| misc("Invalid start_height"))?,
        };
        let stop = match params.at(3) {
            value if value.is_null() => {
                let tip = self.chain.best_hash().map_err(query_error)?;
                let header = self.chain.header(&tip).map_err(query_error)?;
                header
                    .and_then(|header| header.height)
                    .ok_or_else(|| misc("Tip of the chain not found"))?
            }
            value => self
                .height_of(value)?
                .filter(|stop| *stop >= start)
                .ok_or_else(|| misc("Invalid stop_height"))?,
        };
        let scripts = self.scripts_of(objects)?;

        self.filter_scans.begin(start);
        let mut blocks = Value::array();
        // The last height that was looked at.
        let mut end = start;
        let mut next = Some(start);
        let mut completed = true;
        while let Some(height) = next {
            self.interruption_point()?;
            if self.filter_scans.should_abort() {
                completed = false;
                break;
            }
            let left = stop.saturating_sub(height).saturating_add(1);
            let first = self.chain.hash_at(height).map_err(query_error)?;
            // The chain has become shorter.
            let first = first.ok_or_else(|| query_error(QueryError::BlockUnknown))?;
            let rows = self.chain.filters(&first, left.min(FILTERS_MAX));
            let rows = rows.map_err(query_error)?;
            let count = u32::try_from(rows.len())
                .ok()
                .filter(|count| *count > 0)
                .ok_or_else(|| query_error(QueryError::BlockUnknown))?;
            for row in rows {
                let matches = match row.filter {
                    Some(filter) => {
                        filter.match_any(scripts.iter().map(Vec::as_slice))
                            && (!check || self.block_has_scripts(&row.block, &scripts)?)
                    }
                    // Core leaves out what its index does not have yet, and all that it has read with it. A caller who
                    // looks for payments is told of them here.
                    None => self.block_has_scripts(&row.block, &scripts)?,
                };
                if matches {
                    let _ = blocks.push(Value::str(row.block.to_hex()));
                }
            }
            end = height.saturating_add(count.saturating_sub(1)).min(stop);
            self.filter_scans
                .note(end.saturating_sub(start), stop.saturating_sub(start), end);
            next = (end < stop).then(|| end.saturating_add(1));
        }

        let mut result = Value::object();
        put(&mut result, "from_height", Value::uint(start.into()));
        put(&mut result, "to_height", Value::uint(end.into()));
        put(&mut result, "relevant_blocks", blocks);
        put(&mut result, "completed", Value::bool(completed));
        Ok(result)
    }
}
