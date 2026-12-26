//! `admc db sql <query>`: one-shot SQL runner.

use anyhow::{Context, Result};

use super::format::Format;
use super::parser::single_statement;
use super::{DbContext, print_result};

pub fn run(ctx: &mut DbContext, write: bool, format: Format, query: &str) -> Result<()> {
    single_statement(query)?;

    let rows = ctx.open_database(write)?.execute_query(query)?;
    print_result(&rows, format, true).context("failed to write output")
}
