//! Retention thinning policy for pruning old backup snapshots.

use std::cmp::Reverse;
use std::collections::{HashMap, HashSet};
use std::path::Path;

use adamantine_core::config::BackupConfig;
use adamantine_core::text::error_chain;
use chrono::{DateTime, Datelike, Duration, IsoWeek, Utc};

use crate::error::Result;
use crate::index::{BackupEntry, BackupIndex, FileState, Point, save_index};
use crate::verify::{VerifyError, check_point_file};

/// Returns IDs of entries that should be pruned based on the thinning schedule.
///
/// The schedule chooses among the points whose chain resolves and that `is_usable` accepts (all
/// thresholds measured in days from now):
/// - Age < keep_all_days: keep everything.
/// - keep_all_days <= age < keep_daily_days: keep the most recent entry per calendar day.
/// - keep_daily_days <= age < keep_weekly_days: keep the most recent entry per ISO week.
/// - age >= keep_weekly_days: keep the most recent entry per year-month.
///
/// Every entry in the chain of a chosen entry is kept as well, so a base is pruned only when the
/// schedule chooses neither it nor any diff built on it.
///
/// Any other entry is kept, since a good copy of its file or of its base may be put back, but it
/// never takes a period from a point that can be restored. `is_usable` may read whole files, so it
/// is asked only about points `is_known_lost` does not name, in a period that would lose one if all
/// of them were usable: a point found lost only ever adds to what is kept, so no other period can
/// lose any.
fn compute_prunable_entries(
    index: &BackupIndex,
    config: &BackupConfig,
    is_known_lost: impl Fn(Point<'_>) -> bool,
    mut is_usable: impl FnMut(Point<'_>) -> bool,
) -> Vec<String> {
    let now = Utc::now();
    // More days than there are before `now` reach back to the first moment there is.
    let days_ago = |days: u32| {
        now.checked_sub_signed(Duration::days(i64::from(days)))
            .unwrap_or(DateTime::<Utc>::MIN_UTC)
    };
    let keep_all_cutoff = days_ago(config.keep_all_days);
    let keep_daily_cutoff = days_ago(config.keep_daily_days);
    let keep_weekly_cutoff = days_ago(config.keep_weekly_days);

    #[derive(PartialEq, Eq, Hash)]
    enum PeriodKey {
        Daily(i32, u32),      // (year, ordinal day)
        Weekly(i32, IsoWeek), // (iso_year, iso_week)
        Monthly(i32, u32),    // (year, month)
    }
    let thinned_period = |created_at: DateTime<Utc>| {
        if created_at >= keep_all_cutoff {
            None
        } else if created_at >= keep_daily_cutoff {
            Some(PeriodKey::Daily(created_at.year(), created_at.ordinal()))
        } else if created_at >= keep_weekly_cutoff {
            let iso = created_at.iso_week();
            Some(PeriodKey::Weekly(iso.year(), iso))
        } else {
            Some(PeriodKey::Monthly(created_at.year(), created_at.month()))
        }
    };

    let mut newest_first: Vec<(&BackupEntry, Option<Point<'_>>)> = index
        .entries
        .iter()
        .map(|entry| (entry, index.point(&entry.id).ok()))
        .collect();
    newest_first.sort_by_key(|(entry, _)| Reverse(entry.created_at));

    let prunable = |is_lost: &mut dyn FnMut(Point<'_>) -> bool| -> Vec<&BackupEntry> {
        let mut covered_periods: HashSet<PeriodKey> = HashSet::new();
        let mut kept: HashSet<&str> = HashSet::new();
        for &(entry, point) in &newest_first {
            let Some(point) = point else {
                kept.insert(&entry.id);
                continue;
            };
            let chosen = thinned_period(entry.created_at)
                .is_none_or(|period| is_lost(point) || covered_periods.insert(period));
            if chosen {
                kept.extend(point.entries().map(|needed| needed.id.as_str()));
            }
        }
        index
            .entries
            .iter()
            .filter(|entry| !kept.contains(entry.id.as_str()))
            .collect()
    };

    let at_stake: HashSet<PeriodKey> = prunable(&mut |point| is_known_lost(point))
        .into_iter()
        .filter_map(|entry| thinned_period(entry.created_at))
        .collect();
    let is_at_stake = |point: Point<'_>| {
        thinned_period(point.entry().created_at).is_some_and(|period| at_stake.contains(&period))
    };
    prunable(&mut |point| is_known_lost(point) || (is_at_stake(point) && !is_usable(point)))
        .into_iter()
        .map(|entry| entry.id.clone())
        .collect()
}

/// Saves the index in `backups_dir` without the entries of `prunable_ids`, then deletes their files, so
/// an interrupted pass can only leave orphans.
///
/// The folder is flushed to disk in between. So the files of a new point outlive a power cut before
/// anything is changed that they are the way back from, and no file is deleted that an index on
/// disk still lists.
///
/// The index is saved again with an entry whose file could not be deleted, and with the base that
/// entry needs, so that a later pass tries again. That is logged and is no error: the points that are
/// kept are safe either way.
fn apply_prune(mut index: BackupIndex, prunable_ids: &[String], backups_dir: &Path) -> Result<()> {
    let index_path = &backups_dir.join("index.json");
    let prunable: HashSet<&str> = prunable_ids.iter().map(String::as_str).collect();
    let before = index.entries.clone();
    index
        .entries
        .retain(|entry| !prunable.contains(entry.id.as_str()));
    save_index(index_path, &index)?;
    crate::kill_point::reached("backup point index");
    crate::rekey::sync(backups_dir)?;

    let mut undeleted: HashSet<&str> = HashSet::new();
    // A point is listed after its base, so the reverse order meets the points that need a base first.
    for entry in before.iter().rev() {
        let id = entry.id.as_str();
        if !prunable.contains(id) {
            continue;
        }
        if undeleted.contains(id) || !delete_backup_file(&backups_dir.join(&entry.filename)) {
            undeleted.insert(id);
            undeleted.extend(entry.base_id.as_deref());
        }
    }
    if undeleted.is_empty() {
        return Ok(());
    }

    index.entries = before
        .iter()
        .filter(|entry| {
            let id = entry.id.as_str();
            !prunable.contains(id) || undeleted.contains(id)
        })
        .cloned()
        .collect();
    if let Err(error) = save_index(index_path, &index) {
        tracing::warn!(error = %error_chain(&error), "backup.retention.undeleted_files_not_listed");
    }
    Ok(())
}

/// Deletes the file at `path` and returns whether it is gone. A failure is logged.
pub(crate) fn delete_backup_file(path: &Path) -> bool {
    match std::fs::remove_file(path) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
            tracing::warn!(path = %path.display(), error = %error, "backup.retention.file_not_deleted");
            false
        }
        _ => true,
    }
}

/// Prunes `index` as [`compute_prunable_entries`] says and saves it in `backups_dir`. A point is
/// usable when the files it is restored from hash to what the index recorded.
///
/// A file found damaged is remembered in its entry, and is not read again while [`FileState`] sees no
/// change of it. A good one is not remembered: it is read each time a point would be pruned for it,
/// since one that broke without a visible change must not take the place of a good one. Nor is one
/// that could not be read, because the cause may pass without a change of the file.
pub(crate) fn run_retention(
    mut index: BackupIndex,
    config: &BackupConfig,
    backups_dir: &Path,
) -> Result<()> {
    let lost: HashSet<String> = index
        .entries
        .iter()
        .filter(|entry| is_known_lost(backups_dir, entry))
        .map(|entry| entry.id.clone())
        .collect();
    let mut checked: HashMap<String, std::result::Result<(), Option<FileState>>> = HashMap::new();
    let prunable = compute_prunable_entries(
        &index,
        config,
        |point| point.entries().any(|entry| lost.contains(&entry.id)),
        |point| {
            point.entries().all(|entry| {
                checked
                    .entry(entry.id.clone())
                    .or_insert_with(|| check(backups_dir, entry))
                    .is_ok()
            })
        },
    );
    for entry in &mut index.entries {
        if let Some(found) = checked.remove(&entry.id) {
            entry.found_damaged = found.err().flatten();
        }
    }
    apply_prune(index, &prunable, backups_dir)
}

/// Whether the file of `entry` is missing, or has not changed since it was found damaged.
fn is_known_lost(backups_dir: &Path, entry: &BackupEntry) -> bool {
    match FileState::of(&backups_dir.join(&entry.filename)) {
        Ok(state) => entry.found_damaged == Some(state),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            tracing::info!(id = %entry.id, "backup.retention.file_missing");
            true
        }
        Err(_) => false,
    }
}

/// Reads the file of `entry`. Errors when it is not what the index recorded, with the state it has if
/// it could be read and is damaged.
fn check(backups_dir: &Path, entry: &BackupEntry) -> std::result::Result<(), Option<FileState>> {
    // Taken before the file is read, so that a change while it is read is seen the next time.
    let state = FileState::of(&backups_dir.join(&entry.filename));
    check_point_file(backups_dir, entry).map_err(|error| {
        tracing::warn!(id = %entry.id, error = %error_chain(&error), "backup.retention.point_unusable");
        match error {
            VerifyError::FileHashMismatch { .. } => state.ok(),
            _ => None,
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::StdRng;
    use rand::{RngExt, SeedableRng};
    use tempfile::TempDir;

    use crate::index::{BackupType, load_index};

    /// A base when `base_id` is `None`, otherwise a diff.
    fn make_entry(id: &str, base_id: Option<&str>, created_at: DateTime<Utc>) -> BackupEntry {
        let (entry_type, filename) = match base_id {
            None => (BackupType::Base, format!("{id}-base.bak")),
            Some(base) => (BackupType::Diff, format!("{id}-diff-{base}.bak")),
        };
        BackupEntry {
            id: id.to_string(),
            entry_type,
            filename,
            base_id: base_id.map(str::to_string),
            plaintext_hash: "aabb".to_string(),
            file_hash: "ccdd".to_string(),
            plaintext_size: 1024,
            stored_size: 512,
            encrypted: false,
            created_at,
            wrapped_dek: None,
            kek_fingerprint: None,
            found_damaged: None,
        }
    }

    fn default_config() -> BackupConfig {
        BackupConfig {
            enabled: true,
            keep_all_days: 7,
            keep_daily_days: 30,
            keep_weekly_days: 90,
            rebase_threshold_percent: 50,
            rebase_hard_ceiling: 10,
        }
    }

    /// An index of `(id, base_id, created_at)` points.
    fn index_of(points: &[(&str, Option<&str>, DateTime<Utc>)]) -> BackupIndex {
        let mut index = BackupIndex::new();
        for &(id, base_id, created_at) in points {
            index.entries.push(make_entry(id, base_id, created_at));
        }
        index
    }

    #[test]
    fn a_tier_of_any_length_reaches_back_to_every_older_point() {
        let day = Utc::now() - Duration::days(3000);
        let monday = day - Duration::days(i64::from(day.weekday().num_days_from_monday()));
        let index = index_of(&[
            ("monday", None, monday),
            ("tuesday", None, monday + Duration::days(1)),
        ]);
        let ever = u32::MAX;

        for (tiers, prunable) in [
            ([ever, 30, 90], &[][..]),
            ([7, ever, 90], &[]),
            ([7, 30, ever], &["monday"]),
        ] {
            let [keep_all_days, keep_daily_days, keep_weekly_days] = tiers;
            let config = BackupConfig {
                keep_all_days,
                keep_daily_days,
                keep_weekly_days,
                ..default_config()
            };
            let found = compute_prunable_entries(&index, &config, |_| false, |_| true);
            assert_eq!(found, prunable, "{tiers:?}");
        }
    }

    #[test]
    fn prunes_only_points_no_kept_point_needs() {
        let now = Utc::now();
        let days_ago = |days| now - Duration::days(days);
        let at_hour = |days, hour| {
            days_ago(days)
                .date_naive()
                .and_hms_opt(hour, 0, 0)
                .unwrap()
                .and_utc()
        };
        let ten_days_ago = |hour| at_hour(10, hour);
        let monday_before = |days| {
            let day = days_ago(days);
            day - Duration::days(i64::from(day.weekday().num_days_from_monday()))
        };
        let old_month = |day| days_ago(200).with_day(day).unwrap();
        let monday = monday_before(60);

        let cases = [
            (
                "every recent point is kept, several a day included",
                vec![
                    ("first", None, at_hour(3, 1)),
                    ("second", None, at_hour(3, 3)),
                ],
                vec![],
            ),
            (
                "two days of one week each keep a point in the daily tier",
                vec![
                    ("monday", None, monday_before(14)),
                    ("tuesday", None, monday_before(14) + Duration::days(1)),
                ],
                vec![],
            ),
            (
                "two weeks of one month each keep a point in the weekly tier",
                vec![
                    ("tenth", None, days_ago(60).with_day(10).unwrap()),
                    ("twentieth", None, days_ago(60).with_day(20).unwrap()),
                ],
                vec![],
            ),
            (
                "the newest point of a day is kept",
                vec![
                    ("older", None, ten_days_ago(1)),
                    ("newer", None, ten_days_ago(3)),
                ],
                vec!["older"],
            ),
            (
                "the newest point of a week is kept",
                vec![
                    ("monday", None, monday),
                    ("tuesday", None, monday + Duration::days(1)),
                    ("wednesday", None, monday + Duration::days(2)),
                ],
                vec!["monday", "tuesday"],
            ),
            (
                "a base that lost its day is kept for its diffs",
                vec![
                    ("older_base", None, days_ago(40)),
                    ("base", None, ten_days_ago(1)),
                    ("same_day", Some("base"), ten_days_ago(3)),
                    ("d6", Some("base"), days_ago(6)),
                    ("d5", Some("base"), days_ago(5)),
                    ("d4", Some("base"), days_ago(4)),
                    ("d3", Some("base"), days_ago(3)),
                    ("d2", Some("base"), days_ago(2)),
                    ("d1", Some("base"), days_ago(1)),
                ],
                vec![],
            ),
            (
                "a chain with no kept point goes whole",
                vec![
                    ("base_1", None, old_month(10)),
                    ("diff_1", Some("base_1"), old_month(11)),
                    ("base_2", None, old_month(12)),
                    ("diff_2", Some("base_2"), old_month(13)),
                ],
                vec!["base_1", "diff_1"],
            ),
            (
                "a diff without its base does not displace a restorable point",
                vec![
                    ("base", None, ten_days_ago(1)),
                    ("broken", Some("missing"), ten_days_ago(3)),
                    ("new_base", None, days_ago(2)),
                    ("new_diff", Some("new_base"), days_ago(1)),
                ],
                vec![],
            ),
        ];

        let wrong: Vec<_> = cases
            .iter()
            .map(|(rule, points, expected)| {
                let prunable = compute_prunable_entries(
                    &index_of(points),
                    &default_config(),
                    |_| false,
                    |_| true,
                );
                (rule, prunable, expected)
            })
            .filter(|(_, prunable, expected)| prunable != *expected)
            .collect();
        assert!(wrong.is_empty(), "(rule, pruned, expected): {wrong:#?}");
    }

    #[test]
    fn an_unusable_point_is_kept_with_its_base_and_takes_no_period() {
        let day = (Utc::now() - Duration::days(10)).date_naive();
        let at_hour = |hour| day.and_hms_opt(hour, 0, 0).unwrap().and_utc();
        let index = index_of(&[
            ("oldest", None, at_hour(1)),
            ("base", None, at_hour(2)),
            ("good", None, at_hour(3)),
            ("damaged", Some("base"), at_hour(4)),
        ]);

        let prunable = compute_prunable_entries(
            &index,
            &default_config(),
            |_| false,
            |point| point.entry().id != "damaged",
        );

        assert_eq!(prunable, ["oldest"]);
    }

    #[test]
    fn only_points_of_a_period_that_would_lose_one_are_checked() {
        let day = |ago| {
            let date = (Utc::now() - Duration::days(ago)).date_naive();
            date.and_hms_opt(12, 0, 0).unwrap().and_utc()
        };
        let index = index_of(&[
            ("damaged", None, day(14)),
            ("beside_it", None, day(14) + Duration::hours(1)),
            ("alone", None, day(12)),
            ("base", None, day(11)),
            ("its_diff", Some("base"), day(11) + Duration::hours(1)),
            ("earlier", None, day(10)),
            ("later", None, day(10) + Duration::hours(1)),
            ("recent", None, day(1)),
        ]);
        let mut checked = Vec::new();

        let prunable = compute_prunable_entries(
            &index,
            &default_config(),
            |point| point.entry().id == "damaged",
            |point| {
                checked.push(point.entry().id.clone());
                true
            },
        );

        assert_eq!(prunable, ["earlier"]);
        assert_eq!(checked, ["later", "earlier"]);
    }

    /// 1 to 20 points over 400 days, oldest first. About 1 in 5 is a base, 1 in 10 a diff whose
    /// base is missing, and the rest diffs of any earlier point.
    fn random_index(rng: &mut StdRng) -> BackupIndex {
        let now = Utc::now();
        let mut hours_ago: Vec<i64> = (0..rng.random_range(1..=20))
            .map(|_| rng.random_range(0..400 * 24))
            .collect();
        hours_ago.sort_unstable_by(|a, b| b.cmp(a));

        let mut index = BackupIndex::new();
        for (position, hours) in hours_ago.into_iter().enumerate() {
            let base_id = match rng.random_range(0..10) {
                0 => Some("missing".to_string()),
                1 | 2 => None,
                _ if position == 0 => None,
                _ => Some(format!("p{}", rng.random_range(0..position))),
            };
            // Half an hour off the whole day keeps each point clear of a tier boundary.
            let created_at = now - Duration::hours(hours) - Duration::minutes(30);
            index.entries.push(make_entry(
                &format!("p{position}"),
                base_id.as_deref(),
                created_at,
            ));
        }
        index
    }

    #[test]
    fn any_index_keeps_recent_and_newest_points_and_stays_restorable() {
        let config = default_config();
        let keep_all_cutoff = Utc::now() - Duration::days(i64::from(config.keep_all_days));

        for seed in 0..200 {
            let before = random_index(&mut StdRng::seed_from_u64(seed));
            let prunable = compute_prunable_entries(&before, &config, |_| false, |_| true);
            let mut after = BackupIndex::new();
            let survives = |entry: &&BackupEntry| !prunable.contains(&entry.id);
            after
                .entries
                .extend(before.entries.iter().filter(survives).cloned());
            let restorable = |entry: &&BackupEntry| before.point(&entry.id).is_ok();

            let recent = before
                .entries
                .iter()
                .filter(|entry| entry.created_at >= keep_all_cutoff);
            let newest = before.entries.last();
            let newest_restorable = before.entries.iter().rev().find(restorable);
            for wanted in recent.chain(newest).chain(newest_restorable) {
                assert!(
                    after.find_entry(&wanted.id).is_some(),
                    "seed {seed}: {} was pruned",
                    wanted.id
                );
            }
            for kept in after.entries.iter().filter(restorable) {
                assert!(
                    after.point(&kept.id).is_ok(),
                    "seed {seed}: {} lost part of its chain",
                    kept.id
                );
            }
        }
    }

    #[test]
    fn checking_fewer_points_prunes_what_knowing_every_damaged_one_would() {
        for seed in 0..200 {
            let mut rng = StdRng::seed_from_u64(seed);
            let index = random_index(&mut rng);
            let damaged: HashSet<&str> = index
                .entries
                .iter()
                .filter(|_| rng.random_bool(0.3))
                .map(|entry| entry.id.as_str())
                .collect();
            let is_lost = |point: Point<'_>| {
                point
                    .entries()
                    .any(|entry| damaged.contains(entry.id.as_str()))
            };
            let prunable = |is_known_lost: &dyn Fn(Point<'_>) -> bool| {
                compute_prunable_entries(&index, &default_config(), is_known_lost, |point| {
                    !is_lost(point)
                })
            };

            assert_eq!(prunable(&|_| false), prunable(&is_lost), "seed {seed}");
        }
    }

    #[test]
    fn apply_prune_removes_entries_and_the_files_that_exist() {
        let dir = TempDir::new().unwrap();
        let index_path = dir.path().join("index.json");
        let now = Utc::now();
        let index = index_of(&[
            ("missing_file", None, now),
            ("pruned", None, now),
            ("kept", None, now),
        ]);
        let pruned = dir.path().join("pruned-base.bak");
        let kept = dir.path().join("kept-base.bak");
        std::fs::write(&pruned, b"data").unwrap();
        std::fs::write(&kept, b"data").unwrap();

        let prunable = ["missing_file", "pruned"].map(String::from);
        apply_prune(index, &prunable, dir.path()).unwrap();

        assert!(!pruned.exists());
        assert!(kept.exists());
        let remaining = load_index(&index_path).unwrap().entries;
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].id, "kept");
    }

    /// A folder stands in for a file that cannot be deleted.
    #[test]
    fn a_file_that_cannot_be_deleted_stays_listed_with_its_base_and_the_others_are_pruned() {
        let dir = TempDir::new().unwrap();
        let index_path = dir.path().join("index.json");
        let now = Utc::now();
        let index = index_of(&[
            ("first", None, now),
            ("base", None, now),
            ("held", Some("base"), now),
            ("kept", None, now),
            ("last", Some("base"), now),
        ]);
        let deletable = ["first-base.bak", "last-diff-base.bak"].map(|name| dir.path().join(name));
        for file in &deletable {
            std::fs::write(file, b"data").unwrap();
        }
        let base = dir.path().join("base-base.bak");
        std::fs::write(&base, b"data").unwrap();
        std::fs::create_dir(dir.path().join("held-diff-base.bak")).unwrap();

        let prunable = ["first", "base", "held", "last"].map(String::from);
        let pruned = apply_prune(index, &prunable, dir.path());

        assert!(pruned.is_ok(), "{pruned:?}");
        assert!(deletable.iter().all(|file| !file.exists()));
        assert!(base.exists());
        let listed = load_index(&index_path).unwrap().entries;
        let listed: Vec<_> = listed.iter().map(|entry| entry.id.as_str()).collect();
        assert_eq!(listed, ["base", "held", "kept"]);
    }

    #[test]
    fn no_file_is_deleted_while_the_index_that_lists_it_is_not_replaced() {
        let dir = TempDir::new().unwrap();
        let index_path = dir.path().join("index.json");
        std::fs::create_dir(&index_path).unwrap();
        let pruned = dir.path().join("pruned-base.bak");
        std::fs::write(&pruned, b"data").unwrap();

        let index = index_of(&[("pruned", None, Utc::now())]);
        let result = apply_prune(index, &["pruned".to_owned()], dir.path());

        assert!(result.is_err());
        assert!(pruned.exists());
    }
}
