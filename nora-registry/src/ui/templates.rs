// Copyright (c) 2026 The NORA Authors
// SPDX-License-Identifier: MIT

use super::api::{
    ComposerDetail, DashboardResponse, DockerDetail, MavenDetail, PackageDetail, PackageMetadata,
};
use super::components::*;
use super::i18n::{get_translations, Lang};
use crate::datetime::UtcTime;
use crate::registry_type::RegistryType;
use crate::repo_index::RepoInfo;
use crate::tokens::TokenListEntry;
use std::fmt::Write;

/// Renders the main dashboard page with dark theme
/// `can_sign_in`: the caller is not signed in on an instance with authentication, so the
/// upstreams hidden from them would show after signing in.
pub fn render_dashboard(
    data: &DashboardResponse,
    lang: Lang,
    auth_enabled: bool,
    can_sign_in: bool,
) -> String {
    let t = get_translations(lang);
    // Render global stats
    let global_stats = render_global_stats(
        data.global_stats.downloads,
        data.global_stats.uploads,
        data.global_stats.artifacts,
        data.global_stats.cache_hit_percent,
        data.global_stats.storage_bytes,
        lang,
    );

    // Render registry cards
    let registry_cards: String = data
        .registry_stats
        .iter()
        .map(|r| {
            let icon = get_registry_icon(&r.name);
            let display_name = get_registry_title(&r.name);
            render_registry_card(
                display_name,
                icon,
                r.artifact_count,
                r.downloads,
                r.uploads,
                r.size_bytes,
                &format!("/ui/{}", r.name),
                t,
            )
        })
        .collect();

    // Render mount points
    let mount_data: Vec<(String, String, Vec<String>, bool)> = data
        .mount_points
        .iter()
        .map(|m| {
            (
                m.registry.clone(),
                m.mount_path.clone(),
                m.proxy_upstreams.clone(),
                m.proxy_hidden,
            )
        })
        .collect();
    let mount_points = render_mount_points_table(&mount_data, t, can_sign_in);

    // Render activity log
    let activity_rows: String = if data.activity.is_empty() {
        format!(
            r##"<tr><td colspan="5" class="py-8 text-center text-slate-500">{}</td></tr>"##,
            t.no_activity
        )
    } else {
        // Group consecutive identical entries (same action+artifact+registry+source)
        struct GroupedActivity {
            time: String,
            action: String,
            artifact: String,
            registry: String,
            source: String,
            count: usize,
        }

        let mut grouped: Vec<GroupedActivity> = Vec::new();
        for entry in &data.activity {
            let action = entry.action.to_string();
            let is_repeat = grouped.last().is_some_and(|last| {
                last.action == action
                    && last.artifact == entry.artifact
                    && last.registry == entry.registry
                    && last.source == entry.source
            });

            if is_repeat {
                if let Some(last) = grouped.last_mut() {
                    last.count += 1;
                }
            } else {
                grouped.push(GroupedActivity {
                    time: format_relative_time(&entry.timestamp),
                    action,
                    artifact: entry.artifact.clone(),
                    registry: entry.registry.clone(),
                    source: entry.source.clone(),
                    count: 1,
                });
            }
        }

        grouped
            .iter()
            .map(|g| {
                let display_artifact = if g.count > 1 {
                    format!("{} (x{})", g.artifact, g.count)
                } else {
                    g.artifact.clone()
                };
                render_activity_row(
                    &g.time,
                    &g.action,
                    &display_artifact,
                    &g.registry,
                    &g.source,
                )
            })
            .collect()
    };
    let activity_log = render_activity_log(&activity_rows, t);

    let uptime_str = format_uptime(data.uptime_seconds, t);

    // Render bragging footer (demo builds only)
    #[cfg(feature = "demo")]
    let bragging_footer = {
        let stats = BraggingStats::collect(data.registry_stats.len(), data.startup_duration_ms);
        render_bragging_footer(lang, &stats)
    };
    #[cfg(not(feature = "demo"))]
    let bragging_footer = String::new();

    let content = format!(
        r##"
        <div class="mb-6">
            <div class="flex items-center justify-between">
                <div>
                    <h1 class="text-2xl font-bold text-slate-200 mb-1">{}</h1>
                    <p class="text-slate-400">{}</p>
                </div>
                <div class="text-right">
                    <div class="text-sm text-slate-500">{}</div>
                    <div id="uptime" class="text-lg font-semibold text-slate-300">{}</div>
                </div>
            </div>
        </div>

        {}

        <div class="grid grid-cols-2 md:grid-cols-4 lg:grid-cols-7 gap-2 md:gap-3 mb-6">
            {}
        </div>

        <div class="grid grid-cols-1 lg:grid-cols-2 gap-6 mb-6">
            {}
            {}
        </div>

        {}
    "##,
        t.dashboard_title,
        t.dashboard_subtitle,
        t.uptime,
        uptime_str,
        global_stats,
        registry_cards,
        mount_points,
        activity_log,
        bragging_footer,
    );

    let polling_script = render_polling_script(t);
    layout_dark(
        t.dashboard_title,
        &content,
        Some("dashboard"),
        &polling_script,
        lang,
        auth_enabled,
    )
}

/// Format timestamp as relative time (e.g., "2 min ago")
fn format_relative_time(timestamp: &UtcTime) -> String {
    relative_time(*timestamp, UtcTime::now())
}

/// How long before `now` an event at `timestamp` was, in the dashboard's words.
pub(crate) fn relative_time(timestamp: UtcTime, now: UtcTime) -> String {
    let secs = timestamp.seconds_until(now);

    if secs < 60 {
        "just now".to_string()
    } else if secs / 60 < 60 {
        let mins = secs / 60;
        format!("{} min{} ago", mins, if mins == 1 { "" } else { "s" })
    } else if secs / 3600 < 24 {
        let hours = secs / 3600;
        format!("{} hour{} ago", hours, if hours == 1 { "" } else { "s" })
    } else {
        let days = secs / 86_400;
        format!("{} day{} ago", days, if days == 1 { "" } else { "s" })
    }
}

/// Renders a registry list page with pagination
#[allow(clippy::too_many_arguments)]
pub fn render_registry_list_paginated(
    registry_type: &str,
    title: &str,
    repos: &[RepoInfo],
    page: usize,
    limit: usize,
    total: usize,
    lang: Lang,
    auth_enabled: bool,
) -> String {
    let t = get_translations(lang);
    let icon = get_registry_icon(registry_type);

    let table_rows = if repos.is_empty() && page == 1 {
        format!(
            r##"<tr><td colspan="4" class="px-6 py-12 text-center text-slate-500">
            <div class="text-4xl mb-2">📭</div>
            <div>{}</div>
            <div class="text-sm mt-1">{}</div>
        </td></tr>"##,
            t.no_repos_found, t.push_first_artifact
        )
    } else if repos.is_empty() {
        format!(
            r##"<tr><td colspan="4" class="px-6 py-12 text-center text-slate-500">
            <div class="text-4xl mb-2">📭</div>
            <div>{}</div>
        </td></tr>"##,
            t.no_more_items
        )
    } else {
        repos
            .iter()
            .map(|repo| {
                let detail_url =
                    format!("/ui/{}/{}", registry_type, encode_uri_component(&repo.name));
                // For raw registry: show folder/file icons
                let icon = if repo.is_file {
                    r#"<svg class="w-4 h-4 flex-shrink-0 text-slate-400" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M7 21h10a2 2 0 002-2V9.414a1 1 0 00-.293-.707l-5.414-5.414A1 1 0 0012.586 3H7a2 2 0 00-2 2v14a2 2 0 002 2z"/></svg>"#
                } else {
                    r#"<svg class="w-4 h-4 flex-shrink-0 text-slate-400" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M3 7v10a2 2 0 002 2h14a2 2 0 002-2V9a2 2 0 00-2-2h-6l-2-2H5a2 2 0 00-2 2z"/></svg>"#
                };
                let versions_display = if repo.is_file {
                    String::new()
                } else {
                    format!("{}", repo.versions)
                };
                format!(
                    r##"
                <tr class="hover:bg-slate-700 cursor-pointer" data-href="{}" onclick="window.location=this.dataset.href">
                    <td class="px-3 md:px-6 py-3 md:py-4">
                        <div class="flex items-center gap-3">{}<a href="{}" class="text-blue-400 hover:text-blue-300 font-medium">{}</a></div>
                    </td>
                    <td class="px-3 md:px-6 py-3 md:py-4 text-slate-400">{}</td>
                    <td class="px-3 md:px-6 py-3 md:py-4 text-slate-400 hidden md:table-cell">{}</td>
                    <td class="px-3 md:px-6 py-3 md:py-4 text-slate-500 text-sm hidden md:table-cell">{}</td>
                </tr>
            "##,
                    html_escape(&detail_url),
                    icon,
                    html_escape(&detail_url),
                    html_escape(&repo.name),
                    versions_display,
                    format_size(repo.size),
                    html_escape(&repo.updated)
                )
            })
            .collect::<Vec<_>>()
            .join("")
    };

    let version_label = match RegistryType::from_str_opt(registry_type) {
        Some(RegistryType::Docker) => t.tags,
        Some(RegistryType::Raw | RegistryType::Rpm | RegistryType::Deb) => t.items,
        _ => t.versions,
    };

    // Pagination
    let total_pages = total.div_ceil(limit);
    let start_item = if total == 0 {
        0
    } else {
        (page - 1) * limit + 1
    };
    let end_item = (start_item + repos.len()).saturating_sub(1);

    let pagination = if total_pages > 1 {
        let mut pages_html = String::new();

        // Previous button
        if page > 1 {
            let _ = write!(
                pages_html,
                r##"<a href="/ui/{}?page={}&limit={}" class="px-3 py-1 rounded bg-slate-700 hover:bg-slate-600 text-slate-300">←</a>"##,
                registry_type,
                page - 1,
                limit
            );
        } else {
            pages_html.push_str(r##"<span class="px-3 py-1 rounded bg-slate-800 text-slate-600 cursor-not-allowed">←</span>"##);
        }

        // Page numbers (show max 7 pages around current)
        let start_page = if page <= 4 { 1 } else { page - 3 };
        let end_page = (start_page + 6).min(total_pages);

        if start_page > 1 {
            let _ = write!(
                pages_html,
                r##"<a href="/ui/{}?page=1&limit={}" class="px-3 py-1 rounded hover:bg-slate-700 text-slate-400">1</a>"##,
                registry_type, limit
            );
            if start_page > 2 {
                pages_html.push_str(r##"<span class="px-2 text-slate-600">...</span>"##);
            }
        }

        for p in start_page..=end_page {
            if p == page {
                let _ = write!(
                    pages_html,
                    r##"<span class="px-3 py-1 rounded bg-blue-600 text-white font-medium">{}</span>"##,
                    p
                );
            } else {
                let _ = write!(
                    pages_html,
                    r##"<a href="/ui/{}?page={}&limit={}" class="px-3 py-1 rounded hover:bg-slate-700 text-slate-400">{}</a>"##,
                    registry_type, p, limit, p
                );
            }
        }

        if end_page < total_pages {
            if end_page < total_pages - 1 {
                pages_html.push_str(r##"<span class="px-2 text-slate-600">...</span>"##);
            }
            let _ = write!(
                pages_html,
                r##"<a href="/ui/{}?page={}&limit={}" class="px-3 py-1 rounded hover:bg-slate-700 text-slate-400">{}</a>"##,
                registry_type, total_pages, limit, total_pages
            );
        }

        // Next button
        if page < total_pages {
            let _ = write!(
                pages_html,
                r##"<a href="/ui/{}?page={}&limit={}" class="px-3 py-1 rounded bg-slate-700 hover:bg-slate-600 text-slate-300">→</a>"##,
                registry_type,
                page + 1,
                limit
            );
        } else {
            pages_html.push_str(r##"<span class="px-3 py-1 rounded bg-slate-800 text-slate-600 cursor-not-allowed">→</span>"##);
        }

        format!(
            r##"
            <div class="mt-4 flex items-center justify-between">
                <div class="text-sm text-slate-500">
                    {}
                </div>
                <div class="flex items-center gap-1">
                    {}
                </div>
            </div>
            "##,
            t.showing_range
                .replace("{start}", &start_item.to_string())
                .replace("{end}", &end_item.to_string())
                .replace("{total}", &total.to_string()),
            pages_html
        )
    } else if total > 0 {
        format!(
            r##"<div class="mt-4 text-sm text-slate-500">{}</div>"##,
            t.showing_all.replace("{count}", &total.to_string())
        )
    } else {
        String::new()
    };

    let content = format!(
        r##"
        <div class="mb-6 flex flex-col md:flex-row md:items-center md:justify-between gap-4">
            <div class="flex items-center">
                <svg class="w-6 h-6 md:w-8 md:h-8 mr-3 text-slate-400 flex-shrink-0" fill="currentColor" viewBox="0 0 24 24">{}</svg>
                <div>
                    <h1 class="text-xl md:text-2xl font-bold text-slate-200">{}</h1>
                    <p class="text-slate-500">{} {}</p>
                </div>
            </div>
            <div class="flex items-center gap-4">
                <div class="relative w-full md:w-auto">
                    <input type="text"
                           placeholder="{}"
                           class="w-full md:w-auto pl-10 pr-4 py-2 bg-slate-800 border border-slate-600 text-slate-200 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-500 focus:border-transparent placeholder-slate-500"
                           hx-get="/api/ui/{}/search"
                           hx-trigger="keyup changed delay:300ms"
                           hx-target="#repo-table-body"
                           name="q">
                    <svg class="absolute left-3 top-2.5 h-5 w-5 text-slate-500" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                        <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M21 21l-6-6m2-5a7 7 0 11-14 0 7 7 0 0114 0z"/>
                    </svg>
                </div>
            </div>
        </div>

        <div class="bg-[#1e293b] rounded-lg shadow-sm border border-slate-700 overflow-x-auto">
            <table class="w-full">
                <thead class="bg-slate-800 border-b border-slate-700">
                    <tr>
                        <th class="px-3 md:px-6 py-3 text-left text-xs font-semibold text-slate-400 uppercase tracking-wider">{}</th>
                        <th class="px-3 md:px-6 py-3 text-left text-xs font-semibold text-slate-400 uppercase tracking-wider">{}</th>
                        <th class="px-3 md:px-6 py-3 text-left text-xs font-semibold text-slate-400 uppercase tracking-wider hidden md:table-cell">{}</th>
                        <th class="px-3 md:px-6 py-3 text-left text-xs font-semibold text-slate-400 uppercase tracking-wider hidden md:table-cell">{}</th>
                    </tr>
                </thead>
                <tbody id="repo-table-body" class="divide-y divide-slate-700">
                    {}
                </tbody>
            </table>
        </div>
        {}
    "##,
        icon,
        title,
        total,
        t.repositories,
        t.search_placeholder,
        registry_type,
        t.name,
        version_label,
        t.size,
        t.updated,
        table_rows,
        pagination
    );

    layout_dark(title, &content, Some(registry_type), "", lang, auth_enabled)
}

/// Renders Docker image detail page: its pull command and its tags. `filter` keeps the tags whose
/// name holds it as a substring, whatever the case (#855); an empty filter keeps them all.
pub fn render_docker_detail(
    name: &str,
    detail: &DockerDetail,
    filter: &str,
    lang: Lang,
    base_url: &str,
    auth_enabled: bool,
) -> String {
    let _t = get_translations(lang);
    let filter = filter.trim();
    let needle = filter.to_ascii_lowercase();
    let shown: Vec<_> = detail
        .tags
        .iter()
        .filter(|tag| tag.name.to_ascii_lowercase().contains(&needle))
        .collect();
    let tags_heading = if filter.is_empty() {
        format!("Tags ({} total)", detail.tags.len())
    } else {
        format!("Tags ({} of {} total)", shown.len(), detail.tags.len())
    };
    let tags_rows = if shown.is_empty() {
        if filter.is_empty() {
            r##"<tr><td colspan="3" class="px-6 py-8 text-center text-slate-500">No tags found</td></tr>"##.to_string()
        } else {
            format!(
                r##"<tr><td colspan="3" class="px-6 py-8 text-center text-slate-500">No tags match &quot;{}&quot;</td></tr>"##,
                html_escape(filter)
            )
        }
    } else {
        shown
            .iter()
            .map(|tag| {
                format!(
                    r##"
                <tr class="hover:bg-slate-700">
                    <td class="px-3 md:px-6 py-3 md:py-4">
                        <span class="font-mono text-sm bg-slate-700 text-slate-200 px-2 py-1 rounded">{}</span>
                    </td>
                    <td class="px-3 md:px-6 py-3 md:py-4 text-slate-400">{}</td>
                    <td class="px-3 md:px-6 py-3 md:py-4 text-slate-500 text-sm hidden md:table-cell">{}</td>
                </tr>
            "##,
                    html_escape(&tag.name),
                    format_size(tag.size),
                    html_escape(&tag.created)
                )
            })
            .collect::<Vec<_>>()
            .join("")
    };

    let registry_host = base_url
        .trim_start_matches("https://")
        .trim_start_matches("http://");
    // #855: the filter form carries the page's language, so submitting it keeps it.
    let pull_cmd = format!("docker pull {}/{}", registry_host, name);

    let content = format!(
        r##"
        <div class="mb-6">
            <div class="flex items-center mb-2">
                <a href="/ui/docker" class="text-blue-400 hover:text-blue-300">Docker Registry</a>
                <span class="mx-2 text-slate-500">/</span>
                <span class="text-slate-200 font-medium">{}</span>
            </div>
            <div class="flex items-center">
                <svg class="w-6 h-6 md:w-8 md:h-8 mr-3 text-slate-400 flex-shrink-0" fill="currentColor" viewBox="0 0 24 24">{}</svg>
                <h1 class="text-xl md:text-2xl font-bold text-slate-200">{}</h1>
            </div>
        </div>

        <div class="bg-[#1e293b] rounded-lg shadow-sm border border-slate-700 p-3 md:p-6 mb-6">
            <h2 class="text-lg font-semibold text-slate-200 mb-3">Pull Command</h2>
            <div class="flex items-center bg-slate-900 text-green-400 rounded-lg p-3 md:p-4 font-mono text-xs md:text-sm overflow-x-auto">
                <code id="pull-cmd" class="flex-1 whitespace-nowrap">{}</code>
                <button data-cmd="{}" onclick="navigator.clipboard.writeText(this.getAttribute('data-cmd'))" class="ml-4 text-slate-400 hover:text-white transition-colors flex-shrink-0" title="Copy to clipboard">
                    <svg class="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                        <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M8 16H6a2 2 0 01-2-2V6a2 2 0 012-2h8a2 2 0 012 2v2m-6 12h8a2 2 0 002-2v-8a2 2 0 00-2-2h-8a2 2 0 00-2 2v8a2 2 0 002 2z"/>
                    </svg>
                </button>
            </div>
        </div>

        <div class="bg-[#1e293b] rounded-lg shadow-sm border border-slate-700 overflow-x-auto">
            <div class="px-3 md:px-6 py-4 border-b border-slate-700 flex items-center justify-between gap-3 flex-wrap">
                <h2 class="text-lg font-semibold text-slate-200">{}</h2>
                <form method="get" class="w-full md:w-auto">
                    <input type="hidden" name="lang" value="{}">
                    <input type="text" name="q" value="{}" placeholder="Filter tags…"
                        class="w-full md:w-64 px-3 py-2 bg-slate-800 border border-slate-600 text-slate-200 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-500 focus:border-transparent">
                </form>
            </div>
            <table class="w-full">
                <thead class="bg-slate-800 border-b border-slate-700">
                    <tr>
                        <th class="px-3 md:px-6 py-3 text-left text-xs font-semibold text-slate-400 uppercase tracking-wider">Tag</th>
                        <th class="px-3 md:px-6 py-3 text-left text-xs font-semibold text-slate-400 uppercase tracking-wider">Size</th>
                        <th class="px-3 md:px-6 py-3 text-left text-xs font-semibold text-slate-400 uppercase tracking-wider hidden md:table-cell">Created</th>
                    </tr>
                </thead>
                <tbody class="divide-y divide-slate-700">
                    {}
                </tbody>
            </table>
        </div>
    "##,
        html_escape(name),
        icons::DOCKER,
        html_escape(name),
        html_escape(&pull_cmd),
        html_escape(&pull_cmd),
        tags_heading,
        lang.code(),
        html_escape(filter),
        tags_rows
    );

    layout_dark(
        &format!("{} - Docker", name),
        &content,
        Some("docker"),
        "",
        lang,
        auth_enabled,
    )
}

/// Renders a raw directory browser with breadcrumbs and folder/file listing
pub fn render_raw_dir(
    path: &str,
    entries: &[RepoInfo],
    total: usize,
    lang: Lang,
    auth_enabled: bool,
) -> String {
    let t = get_translations(lang);

    // Build breadcrumbs: Raw / docs / api / v1
    let segments: Vec<&str> = path.split('/').collect();
    let mut breadcrumbs =
        r#"<a href="/ui/raw" class="text-blue-400 hover:text-blue-300">Raw</a>"#.to_string();
    for (i, seg) in segments.iter().enumerate() {
        let crumb_path = segments[..=i]
            .iter()
            .copied()
            .map(encode_uri_component)
            .collect::<Vec<_>>()
            .join("/");
        if i == segments.len() - 1 {
            let _ = write!(
                breadcrumbs,
                r#"<span class="mx-2 text-slate-500">/</span><span class="text-slate-200 font-medium">{}</span>"#,
                html_escape(seg)
            );
        } else {
            let _ = write!(
                breadcrumbs,
                r#"<span class="mx-2 text-slate-500">/</span><a href="/ui/raw/{}" class="text-blue-400 hover:text-blue-300">{}</a>"#,
                crumb_path,
                html_escape(seg)
            );
        }
    }

    let rows: String = entries
        .iter()
        .map(|entry| {
            let icon = if entry.is_file {
                r#"<svg class="w-4 h-4 flex-shrink-0 text-slate-400" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M7 21h10a2 2 0 002-2V9.414a1 1 0 00-.293-.707l-5.414-5.414A1 1 0 0012.586 3H7a2 2 0 00-2 2v14a2 2 0 002 2z"/></svg>"#
            } else {
                r#"<svg class="w-4 h-4 flex-shrink-0 text-slate-400" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M3 7v10a2 2 0 002 2h14a2 2 0 002-2V9a2 2 0 00-2-2h-6l-2-2H5a2 2 0 00-2 2z"/></svg>"#
            };
            let encoded_path = path
                .split('/')
                .map(encode_uri_component)
                .collect::<Vec<_>>()
                .join("/");
            let href = format!("/ui/raw/{}/{}", encoded_path, encode_uri_component(&entry.name));
            let versions_display = if entry.is_file {
                String::new()
            } else {
                format!("{}", entry.versions)
            };
            format!(
                r##"
                <tr class="hover:bg-slate-700 cursor-pointer" data-href="{}" onclick="window.location=this.dataset.href">
                    <td class="px-3 md:px-6 py-3 md:py-4">
                        <div class="flex items-center gap-3">{}<a href="{}" class="text-blue-400 hover:text-blue-300 font-medium">{}</a></div>
                    </td>
                    <td class="px-3 md:px-6 py-3 md:py-4 text-slate-400">{}</td>
                    <td class="px-3 md:px-6 py-3 md:py-4 text-slate-400 hidden md:table-cell">{}</td>
                    <td class="px-3 md:px-6 py-3 md:py-4 text-slate-500 text-sm hidden md:table-cell">{}</td>
                </tr>
            "##,
                html_escape(&href), icon, html_escape(&href), html_escape(&entry.name),
                versions_display, format_size(entry.size), html_escape(&entry.updated)
            )
        })
        .collect();

    let showing = t.showing_all.replace("{count}", &total.to_string());

    let content = format!(
        r##"
        <div class="mb-6">
            <div class="flex items-center mb-4 text-sm">{breadcrumbs}</div>
            <div class="flex items-center">
                <svg class="w-6 h-6 mr-3 text-slate-400 flex-shrink-0" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M3 7v10a2 2 0 002 2h14a2 2 0 002-2V9a2 2 0 00-2-2h-6l-2-2H5a2 2 0 00-2 2z"/></svg>
                <h1 class="text-2xl font-bold text-slate-200">{title}</h1>
            </div>
        </div>

        <div class="bg-[#1e293b] rounded-lg shadow-sm border border-slate-700 overflow-x-auto">
            <table class="w-full">
                <thead class="bg-slate-800 border-b border-slate-700">
                    <tr>
                        <th class="px-3 md:px-6 py-3 text-left text-xs font-semibold text-slate-400 uppercase tracking-wider">{col_name}</th>
                        <th class="px-3 md:px-6 py-3 text-left text-xs font-semibold text-slate-400 uppercase tracking-wider">{col_versions}</th>
                        <th class="px-3 md:px-6 py-3 text-left text-xs font-semibold text-slate-400 uppercase tracking-wider hidden md:table-cell">{col_size}</th>
                        <th class="px-3 md:px-6 py-3 text-left text-xs font-semibold text-slate-400 uppercase tracking-wider hidden md:table-cell">{col_updated}</th>
                    </tr>
                </thead>
                <tbody class="divide-y divide-slate-700">
                    {rows}
                </tbody>
            </table>
            <div class="mt-4 mb-4 ml-4 text-sm text-slate-500">{showing}</div>
        </div>
    "##,
        breadcrumbs = breadcrumbs,
        title = html_escape(segments.last().unwrap_or(&path)),
        col_name = t.name,
        col_versions = t.items,
        col_size = t.size,
        col_updated = t.updated,
        rows = rows,
        showing = showing,
    );

    layout_dark(
        &format!("{} — Raw", path),
        &content,
        Some("raw"),
        "",
        lang,
        auth_enabled,
    )
}

/// HTMX search bar that filters a registry's repo list into `#repo-table-body`.
/// The hierarchical browsers (Maven/Go) embed this so they honour the same
/// search contract as the flat-list pages — `/api/ui/<registry>/search` is a
/// generic handler that works for every registry type.
fn registry_search_bar(registry: &str, placeholder: &str) -> String {
    format!(
        r##"<div class="flex items-center justify-end mb-4">
            <div class="relative w-full md:w-auto">
                <input type="text" placeholder="{placeholder}"
                    class="w-full md:w-auto pl-10 pr-4 py-2 bg-slate-800 border border-slate-600 text-slate-200 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-500 focus:border-transparent placeholder-slate-500"
                    hx-get="/api/ui/{registry}/search" hx-trigger="keyup changed delay:300ms"
                    hx-target="#repo-table-body" name="q">
                <svg class="absolute left-3 top-2.5 h-5 w-5 text-slate-500" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M21 21l-6-6m2-5a7 7 0 11-14 0 7 7 0 0114 0z"/></svg>
            </div>
        </div>"##
    )
}

/// Renders a Maven namespace directory browser with breadcrumbs
pub fn render_maven_dir(
    path: &str,
    entries: &[RepoInfo],
    total: usize,
    lang: Lang,
    auth_enabled: bool,
) -> String {
    let t = get_translations(lang);

    // Build breadcrumbs: Maven Repository / com / example / webapp
    let mut breadcrumbs =
        r#"<a href="/ui/maven" class="text-blue-400 hover:text-blue-300">Maven</a>"#.to_string();
    if !path.is_empty() {
        let segments: Vec<&str> = path.split('/').collect();
        for (i, seg) in segments.iter().enumerate() {
            let crumb_path = segments[..=i].join("/");
            if i == segments.len() - 1 {
                let _ = write!(
                    breadcrumbs,
                    r#"<span class="mx-2 text-slate-500">/</span><span class="text-slate-200 font-medium">{}</span>"#,
                    html_escape(seg)
                );
            } else {
                let _ = write!(
                    breadcrumbs,
                    r#"<span class="mx-2 text-slate-500">/</span><a href="/ui/maven/{}" class="text-blue-400 hover:text-blue-300">{}</a>"#,
                    encode_path(&crumb_path),
                    html_escape(seg)
                );
            }
        }
    }

    let folder_icon = r#"<svg class="w-4 h-4 flex-shrink-0 text-slate-400" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M3 7v10a2 2 0 002 2h14a2 2 0 002-2V9a2 2 0 00-2-2h-6l-2-2H5a2 2 0 00-2 2z"/></svg>"#;

    let rows: String = entries
        .iter()
        .map(|entry| {
            let href = if path.is_empty() {
                format!("/ui/maven/{}", encode_uri_component(&entry.name))
            } else {
                format!("/ui/maven/{}/{}", encode_path(path), encode_uri_component(&entry.name))
            };
            format!(
                r##"
                <tr class="hover:bg-slate-700 cursor-pointer" data-href="{}" onclick="window.location=this.dataset.href">
                    <td class="px-3 md:px-6 py-3 md:py-4">
                        <div class="flex items-center gap-3">{}<a href="{}" class="text-blue-400 hover:text-blue-300 font-medium">{}</a></div>
                    </td>
                    <td class="px-3 md:px-6 py-3 md:py-4 text-slate-400">{}</td>
                    <td class="px-3 md:px-6 py-3 md:py-4 text-slate-400 hidden md:table-cell">{}</td>
                    <td class="px-3 md:px-6 py-3 md:py-4 text-slate-500 text-sm hidden md:table-cell">{}</td>
                </tr>
            "##,
                html_escape(&href),
                folder_icon,
                html_escape(&href),
                html_escape(&entry.name),
                entry.versions,
                format_size(entry.size),
                html_escape(&entry.updated),
            )
        })
        .collect();

    let title_display = if path.is_empty() {
        "Maven Repository".to_string()
    } else {
        html_escape(path.rsplit('/').next().unwrap_or(path))
    };
    let showing = t.showing_all.replace("{count}", &total.to_string());

    let content = format!(
        r##"
        <div class="mb-6">
            <div class="flex items-center mb-4 text-sm">{breadcrumbs}</div>
            <div class="flex items-center">
                <svg class="w-6 h-6 md:w-8 md:h-8 mr-3 text-slate-400 flex-shrink-0" fill="currentColor" viewBox="0 0 24 24">{icon}</svg>
                <h1 class="text-xl md:text-2xl font-bold text-slate-200">{title}</h1>
            </div>
        </div>

        {search_bar}

        <div class="bg-[#1e293b] rounded-lg shadow-sm border border-slate-700 overflow-x-auto">
            <table class="w-full">
                <thead class="bg-slate-800 border-b border-slate-700">
                    <tr>
                        <th class="px-3 md:px-6 py-3 text-left text-xs font-semibold text-slate-400 uppercase tracking-wider">{col_name}</th>
                        <th class="px-3 md:px-6 py-3 text-left text-xs font-semibold text-slate-400 uppercase tracking-wider">{col_items}</th>
                        <th class="px-3 md:px-6 py-3 text-left text-xs font-semibold text-slate-400 uppercase tracking-wider hidden md:table-cell">{col_size}</th>
                        <th class="px-3 md:px-6 py-3 text-left text-xs font-semibold text-slate-400 uppercase tracking-wider hidden md:table-cell">{col_updated}</th>
                    </tr>
                </thead>
                <tbody id="repo-table-body" class="divide-y divide-slate-700">
                    {rows}
                </tbody>
            </table>
            <div class="mt-4 mb-4 ml-4 text-sm text-slate-500">{showing}</div>
        </div>
    "##,
        breadcrumbs = breadcrumbs,
        search_bar = registry_search_bar("maven", "Search Maven artifacts…"),
        icon = icons::MAVEN,
        title = title_display,
        col_name = t.name,
        col_items = t.items,
        col_size = t.size,
        col_updated = t.updated,
        rows = rows,
        showing = showing,
    );

    layout_dark(
        &format!("Maven — {}", if path.is_empty() { "Browse" } else { path }),
        &content,
        Some("maven"),
        "",
        lang,
        auth_enabled,
    )
}

/// Renders a Go module namespace browser with breadcrumbs and folder listing
pub fn render_go_dir(
    path: &str,
    entries: &[RepoInfo],
    total: usize,
    lang: Lang,
    auth_enabled: bool,
) -> String {
    let t = get_translations(lang);

    // Build breadcrumbs: Go Modules / github.com / gin-gonic
    let mut breadcrumbs =
        r#"<a href="/ui/go" class="text-blue-400 hover:text-blue-300">Go Modules</a>"#.to_string();
    if !path.is_empty() {
        let segments: Vec<&str> = path.split('/').collect();
        for (i, seg) in segments.iter().enumerate() {
            let crumb_path = segments[..=i].join("/");
            if i == segments.len() - 1 {
                let _ = write!(
                    breadcrumbs,
                    r#"<span class="mx-2 text-slate-500">/</span><span class="text-slate-200 font-medium">{}</span>"#,
                    html_escape(seg)
                );
            } else {
                let _ = write!(
                    breadcrumbs,
                    r#"<span class="mx-2 text-slate-500">/</span><a href="/ui/go/{}" class="text-blue-400 hover:text-blue-300">{}</a>"#,
                    encode_path(&crumb_path),
                    html_escape(seg)
                );
            }
        }
    }

    let folder_icon = r#"<svg class="w-4 h-4 flex-shrink-0 text-slate-400" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M3 7v10a2 2 0 002 2h14a2 2 0 002-2V9a2 2 0 00-2-2h-6l-2-2H5a2 2 0 00-2 2z"/></svg>"#;

    let rows: String = entries
        .iter()
        .map(|entry| {
            let href = if path.is_empty() {
                format!("/ui/go/{}", encode_uri_component(&entry.name))
            } else {
                format!(
                    "/ui/go/{}/{}",
                    encode_path(path),
                    encode_uri_component(&entry.name)
                )
            };
            format!(
                r##"
                <tr class="hover:bg-slate-700 cursor-pointer" data-href="{}" onclick="window.location=this.dataset.href">
                    <td class="px-3 md:px-6 py-3 md:py-4">
                        <div class="flex items-center gap-3">{}<a href="{}" class="text-blue-400 hover:text-blue-300 font-medium">{}</a></div>
                    </td>
                    <td class="px-3 md:px-6 py-3 md:py-4 text-slate-400">{}</td>
                    <td class="px-3 md:px-6 py-3 md:py-4 text-slate-400 hidden md:table-cell">{}</td>
                    <td class="px-3 md:px-6 py-3 md:py-4 text-slate-500 text-sm hidden md:table-cell">{}</td>
                </tr>
            "##,
                html_escape(&href),
                folder_icon,
                html_escape(&href),
                html_escape(&entry.name),
                entry.versions,
                format_size(entry.size),
                html_escape(&entry.updated),
            )
        })
        .collect();

    let title_display = if path.is_empty() {
        "Go Modules".to_string()
    } else {
        html_escape(path.rsplit('/').next().unwrap_or(path))
    };
    let showing = t.showing_all.replace("{count}", &total.to_string());

    let content = format!(
        r##"
        <div class="mb-6">
            <div class="flex items-center mb-4 text-sm">{breadcrumbs}</div>
            <div class="flex items-center">
                <svg class="w-6 h-6 md:w-8 md:h-8 mr-3 text-slate-400 flex-shrink-0" fill="currentColor" viewBox="0 0 24 24">{icon}</svg>
                <h1 class="text-xl md:text-2xl font-bold text-slate-200">{title}</h1>
            </div>
        </div>

        {search_bar}

        <div class="bg-[#1e293b] rounded-lg shadow-sm border border-slate-700 overflow-x-auto">
            <table class="w-full">
                <thead class="bg-slate-800 border-b border-slate-700">
                    <tr>
                        <th class="px-3 md:px-6 py-3 text-left text-xs font-semibold text-slate-400 uppercase tracking-wider">{col_name}</th>
                        <th class="px-3 md:px-6 py-3 text-left text-xs font-semibold text-slate-400 uppercase tracking-wider">{col_items}</th>
                        <th class="px-3 md:px-6 py-3 text-left text-xs font-semibold text-slate-400 uppercase tracking-wider hidden md:table-cell">{col_size}</th>
                        <th class="px-3 md:px-6 py-3 text-left text-xs font-semibold text-slate-400 uppercase tracking-wider hidden md:table-cell">{col_updated}</th>
                    </tr>
                </thead>
                <tbody id="repo-table-body" class="divide-y divide-slate-700">
                    {rows}
                </tbody>
            </table>
            <div class="mt-4 mb-4 ml-4 text-sm text-slate-500">{showing}</div>
        </div>
    "##,
        breadcrumbs = breadcrumbs,
        search_bar = registry_search_bar("go", "Search Go modules…"),
        icon = icons::GO,
        title = title_display,
        col_name = t.name,
        col_items = t.items,
        col_size = t.size,
        col_updated = t.updated,
        rows = rows,
        showing = showing,
    );

    layout_dark(
        &format!(
            "Go Modules — {}",
            if path.is_empty() { "Browse" } else { path }
        ),
        &content,
        Some("go"),
        "",
        lang,
        auth_enabled,
    )
}

/// Renders Ansible Galaxy namespace browser with breadcrumbs
pub fn render_ansible_dir(
    path: &str,
    entries: &[RepoInfo],
    total: usize,
    lang: Lang,
    auth_enabled: bool,
) -> String {
    let t = get_translations(lang);

    // Build breadcrumbs: Ansible Galaxy / community / general
    let mut breadcrumbs =
        r#"<a href="/ui/ansible" class="text-blue-400 hover:text-blue-300">Ansible Galaxy</a>"#
            .to_string();
    if !path.is_empty() {
        let segments: Vec<&str> = path.split('/').collect();
        for (i, seg) in segments.iter().enumerate() {
            let crumb_path = segments[..=i].join("/");
            if i == segments.len() - 1 {
                let _ = write!(
                    breadcrumbs,
                    r#"<span class="mx-2 text-slate-500">/</span><span class="text-slate-200 font-medium">{}</span>"#,
                    html_escape(seg)
                );
            } else {
                let _ = write!(
                    breadcrumbs,
                    r#"<span class="mx-2 text-slate-500">/</span><a href="/ui/ansible/{}" class="text-blue-400 hover:text-blue-300">{}</a>"#,
                    encode_path(&crumb_path),
                    html_escape(seg)
                );
            }
        }
    }

    let folder_icon = r#"<svg class="w-4 h-4 flex-shrink-0 text-slate-400" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M3 7v10a2 2 0 002 2h14a2 2 0 002-2V9a2 2 0 00-2-2h-6l-2-2H5a2 2 0 00-2 2z"/></svg>"#;

    let rows: String = entries
        .iter()
        .map(|entry| {
            let href = if path.is_empty() {
                format!("/ui/ansible/{}", encode_uri_component(&entry.name))
            } else {
                format!(
                    "/ui/ansible/{}/{}",
                    encode_path(path),
                    encode_uri_component(&entry.name)
                )
            };
            format!(
                r##"
                <tr class="hover:bg-slate-700 cursor-pointer" data-href="{}" onclick="window.location=this.dataset.href">
                    <td class="px-3 md:px-6 py-3 md:py-4">
                        <div class="flex items-center gap-3">{}<a href="{}" class="text-blue-400 hover:text-blue-300 font-medium">{}</a></div>
                    </td>
                    <td class="px-3 md:px-6 py-3 md:py-4 text-slate-400">{}</td>
                </tr>
            "##,
                html_escape(&href),
                folder_icon,
                html_escape(&href),
                html_escape(&entry.name),
                entry.versions,
            )
        })
        .collect();

    let title_display = if path.is_empty() {
        "Ansible Galaxy".to_string()
    } else {
        html_escape(path.rsplit('/').next().unwrap_or(path))
    };

    // Column header: "Items" at root (namespace count), "Versions" at namespace level
    let col_count_label = if path.is_empty() { t.items } else { t.versions };

    let showing = t.showing_all.replace("{count}", &total.to_string());

    let content = format!(
        r##"
        <div class="mb-6">
            <div class="flex items-center mb-4 text-sm">{breadcrumbs}</div>
            <div class="flex items-center">
                <svg class="w-6 h-6 md:w-8 md:h-8 mr-3 text-slate-400 flex-shrink-0" fill="currentColor" viewBox="0 0 24 24">{icon}</svg>
                <h1 class="text-xl md:text-2xl font-bold text-slate-200">{title}</h1>
            </div>
        </div>

        <div class="bg-[#1e293b] rounded-lg shadow-sm border border-slate-700 overflow-x-auto">
            <table class="w-full">
                <thead class="bg-slate-800 border-b border-slate-700">
                    <tr>
                        <th class="px-3 md:px-6 py-3 text-left text-xs font-semibold text-slate-400 uppercase tracking-wider">{col_name}</th>
                        <th class="px-3 md:px-6 py-3 text-left text-xs font-semibold text-slate-400 uppercase tracking-wider">{col_count}</th>
                    </tr>
                </thead>
                <tbody class="divide-y divide-slate-700">
                    {rows}
                </tbody>
            </table>
            <div class="mt-4 mb-4 ml-4 text-sm text-slate-500">{showing}</div>
        </div>
    "##,
        breadcrumbs = breadcrumbs,
        icon = icons::ANSIBLE,
        title = title_display,
        col_name = t.name,
        col_count = col_count_label,
        rows = rows,
        showing = showing,
    );

    layout_dark(
        &format!(
            "Ansible Galaxy — {}",
            if path.is_empty() { "Browse" } else { path }
        ),
        &content,
        Some("ansible"),
        "",
        lang,
        auth_enabled,
    )
}

/// Renders CPAN directory browser with breadcrumbs
pub fn render_cpan_dir(
    path: &str,
    entries: &[RepoInfo],
    total: usize,
    lang: Lang,
    auth_enabled: bool,
) -> String {
    let t = get_translations(lang);

    let mut breadcrumbs =
        r#"<a href="/ui/cpan" class="text-blue-400 hover:text-blue-300">CPAN</a>"#.to_string();
    if !path.is_empty() {
        let segments: Vec<&str> = path.split('/').collect();
        for (i, seg) in segments.iter().enumerate() {
            let crumb_path = segments[..=i]
                .iter()
                .copied()
                .map(encode_uri_component)
                .collect::<Vec<_>>()
                .join("/");
            if i == segments.len() - 1 {
                let _ = write!(
                    breadcrumbs,
                    r#"<span class="mx-2 text-slate-500">/</span><span class="text-slate-200 font-medium">{}</span>"#,
                    html_escape(seg)
                );
            } else {
                let _ = write!(
                    breadcrumbs,
                    r#"<span class="mx-2 text-slate-500">/</span><a href="/ui/cpan/{}" class="text-blue-400 hover:text-blue-300">{}</a>"#,
                    crumb_path,
                    html_escape(seg)
                );
            }
        }
    }

    let folder_icon = r#"<svg class="w-4 h-4 flex-shrink-0 text-slate-400" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M3 7v10a2 2 0 002 2h14a2 2 0 002-2V9a2 2 0 00-2-2h-6l-2-2H5a2 2 0 00-2 2z"/></svg>"#;

    let rows: String = entries
        .iter()
        .map(|entry| {
            let encoded_path = path
                .split('/')
                .map(encode_uri_component)
                .collect::<Vec<_>>()
                .join("/");
            let href = if path.is_empty() {
                format!("/ui/cpan/{}", encode_uri_component(&entry.name))
            } else {
                format!(
                    "/ui/cpan/{}/{}",
                    encoded_path,
                    encode_uri_component(&entry.name)
                )
            };
            format!(
                r##"
                <tr class="hover:bg-slate-700 cursor-pointer" data-href="{}" onclick="window.location=this.dataset.href">
                    <td class="px-3 md:px-6 py-3 md:py-4">
                        <div class="flex items-center gap-3">{}<a href="{}" class="text-blue-400 hover:text-blue-300 font-medium">{}</a></div>
                    </td>
                    <td class="px-3 md:px-6 py-3 md:py-4 text-slate-400">{}</td>
                </tr>
            "##,
                html_escape(&href),
                folder_icon,
                html_escape(&href),
                html_escape(&entry.name),
                entry.versions,
            )
        })
        .collect();

    let title_display = if path.is_empty() {
        "CPAN".to_string()
    } else {
        html_escape(path.rsplit('/').next().unwrap_or(path))
    };

    let showing = t.showing_all.replace("{count}", &total.to_string());

    let content = format!(
        r##"
        <div class="mb-6">
            <div class="flex items-center mb-4 text-sm">{breadcrumbs}</div>
            <div class="flex items-center">
                <svg class="w-6 h-6 md:w-8 md:h-8 mr-3 text-slate-400 flex-shrink-0" fill="currentColor" viewBox="0 0 24 24">{icon}</svg>
                <h1 class="text-xl md:text-2xl font-bold text-slate-200">{title}</h1>
            </div>
        </div>

        <div class="bg-[#1e293b] rounded-lg shadow-sm border border-slate-700 overflow-x-auto">
            <table class="w-full">
                <thead class="bg-slate-800 border-b border-slate-700">
                    <tr>
                        <th class="px-3 md:px-6 py-3 text-left text-xs font-semibold text-slate-400 uppercase tracking-wider">{col_name}</th>
                        <th class="px-3 md:px-6 py-3 text-left text-xs font-semibold text-slate-400 uppercase tracking-wider">{col_count}</th>
                    </tr>
                </thead>
                <tbody class="divide-y divide-slate-700">
                    {rows}
                </tbody>
            </table>
            <div class="mt-4 mb-4 ml-4 text-sm text-slate-500">{showing}</div>
        </div>
    "##,
        breadcrumbs = breadcrumbs,
        icon = icons::CPAN,
        title = title_display,
        col_name = t.name,
        col_count = t.items,
        rows = rows,
        showing = showing,
    );

    layout_dark(
        &format!("CPAN — {}", if path.is_empty() { "Browse" } else { path }),
        &content,
        Some("cpan"),
        "",
        lang,
        auth_enabled,
    )
}

/// Renders package detail page (npm, cargo, pypi)
pub fn render_package_detail(
    registry_type: &str,
    name: &str,
    detail: &PackageDetail,
    lang: Lang,
    base_url: &str,
    auth_enabled: bool,
) -> String {
    let _t = get_translations(lang);
    let rt = RegistryType::from_str_opt(registry_type);
    let icon = get_registry_icon(registry_type);
    let registry_title = get_registry_title(registry_type);
    let detail_link_name = if rt == Some(RegistryType::Cpan) {
        name.split('/')
            .map(encode_uri_component)
            .collect::<Vec<_>>()
            .join("/")
    } else {
        encode_uri_component(name)
    };

    let file_icon = if rt == Some(RegistryType::Raw) {
        r#"<svg class="w-4 h-4 flex-shrink-0 text-slate-400" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M7 21h10a2 2 0 002-2V9.414a1 1 0 00-.293-.707l-5.414-5.414A1 1 0 0012.586 3H7a2 2 0 00-2 2v14a2 2 0 002 2z"/></svg>"#
    } else {
        ""
    };

    let versions_rows = if detail.versions.is_empty() {
        format!(
            r##"<tr><td colspan="3" class="px-6 py-8 text-center text-slate-500">{}</td></tr>"##,
            _t.no_repos_found
        )
    } else {
        detail
            .versions
            .iter()
            .map(|v| {
                let size_display = if v.cached {
                    format_size(v.size)
                } else {
                    "\u{2014}".to_string() // em dash
                };
                let cached_badge = if v.cached {
                    r#"<span class="ml-2 px-1.5 py-0.5 text-xs font-medium text-green-400 bg-green-900/30 border border-green-800 rounded">cached</span>"#
                } else {
                    ""
                };
                let annotations = if v.annotations.is_empty() {
                    String::new()
                } else {
                    let chips: Vec<String> = v
                        .annotations
                        .iter()
                        .map(|(key, value)| {
                            format!(
                                r#"<span class="inline-block px-1.5 py-0.5 text-xs font-mono text-slate-300 bg-slate-700 border border-slate-600 rounded">{}={}</span>"#,
                                html_escape(key),
                                html_escape(value)
                            )
                        })
                        .collect();
                    format!(r#"<div class="mt-1">{}</div>"#, chips.join(" "))
                };
                format!(
                    r##"
                <tr class="hover:bg-slate-700 cursor-pointer version-row" data-version="{ver}">
                    <td class="px-3 md:px-6 py-3 md:py-4">
                        <div class="flex items-center gap-2">{icon}<span class="font-mono text-sm bg-slate-700 text-slate-200 px-2 py-1 rounded">{ver}</span>{badge}</div>{annotations}
                    </td>
                    <td class="px-3 md:px-6 py-3 md:py-4 text-slate-400">{size}</td>
                    <td class="px-3 md:px-6 py-3 md:py-4 text-slate-500 text-sm hidden md:table-cell">{pub_date}</td>
                </tr>
            "##,
                    ver = html_escape(&v.version),
                    icon = file_icon,
                    badge = cached_badge,
                    annotations = annotations,
                    size = size_display,
                    pub_date = html_escape(&v.published)
                )
            })
            .collect::<Vec<_>>()
            .join("")
    };

    let prerelease_toggle = if detail.prerelease_count > 0 {
        format!(
            r##"<a href="/ui/{}/{}?prerelease=true" class="text-sm text-blue-400 hover:text-blue-300">+ {} pre-release</a>"##,
            registry_type, detail_link_name, detail.prerelease_count
        )
    } else {
        String::new()
    };

    // "Show all N stable versions" link when list is truncated
    let show_all_link = if detail.total_stable > detail.versions.len() {
        format!(
            r##"<a href="/ui/{}/{}?all=true" class="block text-center py-3 text-sm text-blue-400 hover:text-blue-300 border-t border-slate-700">Show all {} stable versions</a>"##,
            registry_type, detail_link_name, detail.total_stable
        )
    } else {
        String::new()
    };

    let install_cmd = match rt {
        Some(RegistryType::Npm) => format!("npm install {} --registry {}/npm", name, base_url),
        Some(RegistryType::Cargo) => format!("cargo add {}", name),
        Some(RegistryType::PyPI) => {
            format!("pip install {} --index-url {}/simple", name, base_url)
        }
        Some(RegistryType::Go) => format!("GOPROXY={}/go go get {}", base_url, name),
        Some(RegistryType::Raw) => {
            if detail.versions.len() == 1 && detail.versions[0].version == name {
                // Root-level file — direct download URL
                format!("curl -O {}/raw/{}", base_url, name)
            } else {
                format!("curl -O {}/raw/{}/<file>", base_url, name)
            }
        }
        Some(RegistryType::Nuget) => format!(
            "dotnet add package {} --source {}/nuget/v3/index.json",
            name, base_url
        ),
        Some(RegistryType::Gems) => format!("gem install {} --source {}/gems", name, base_url),
        Some(RegistryType::Terraform) => format!(
            "# In required_providers block:\n  source = \"{}/terraform/{}\"",
            base_url
                .trim_start_matches("https://")
                .trim_start_matches("http://"),
            name
        ),
        Some(RegistryType::Ansible) => format!("ansible-galaxy collection install {}", name),
        Some(RegistryType::PubDart) => format!(
            "# pubspec.yaml:\n  hosted: {}/pub\n  # then: dart pub get",
            base_url
        ),
        Some(RegistryType::Conan) => format!("conan install --requires={}/ -r nora", name),
        Some(RegistryType::Rpm) => format!(
            "dnf config-manager --add-repo {}/rpm/{}\n# then set gpgcheck=0 repo_gpgcheck=0 in the .repo file",
            base_url, name
        ),
        Some(RegistryType::Deb) => format!(
            "echo 'deb [trusted=yes] {}/deb/{} ./' | sudo tee /etc/apt/sources.list.d/nora-{}.list && sudo apt-get update",
            base_url, name, name
        ),
        Some(RegistryType::Cpan) => {
            let distribution = name.rsplit('/').next().unwrap_or(name);
            let package_name = distribution.replace('-', "::");
            format!("cpanm --from {}/cpan {}", base_url, package_name)
        }
        Some(RegistryType::HuggingFace) => format!("HF_ENDPOINT={}/hf hf download {}", base_url, name),
        _ => String::new(),
    };

    // Build breadcrumbs — make each path segment clickable for hierarchical names
    let breadcrumb_html = if rt == Some(RegistryType::Ansible) && name.contains('.') {
        // Ansible: community.general → Ansible Galaxy / community / general
        let parts: Vec<&str> = name.splitn(2, '.').collect();
        let mut crumbs = format!(
            r#"<a href="/ui/ansible" class="text-blue-400 hover:text-blue-300">{}</a>"#,
            registry_title
        );
        let _ = write!(
            crumbs,
            r#"<span class="mx-2 text-slate-500">/</span><a href="/ui/ansible/{}" class="text-blue-400 hover:text-blue-300">{}</a>"#,
            encode_uri_component(parts[0]),
            html_escape(parts[0])
        );
        if parts.len() > 1 {
            let _ = write!(
                crumbs,
                r#"<span class="mx-2 text-slate-500">/</span><span class="text-slate-200 font-medium">{}</span>"#,
                html_escape(parts[1])
            );
        }
        crumbs
    } else if name.contains('/') {
        let segments: Vec<&str> = name.split('/').collect();
        let mut crumbs = format!(
            r#"<a href="/ui/{}" class="text-blue-400 hover:text-blue-300">{}</a>"#,
            registry_type, registry_title
        );
        for (i, seg) in segments.iter().enumerate() {
            let crumb_path = segments[..=i]
                .iter()
                .copied()
                .map(encode_uri_component)
                .collect::<Vec<_>>()
                .join("/");
            // A Hugging Face owner is not a repository and has no page: the segment is text.
            if i == segments.len() - 1 || rt == Some(RegistryType::HuggingFace) {
                let class = if i == segments.len() - 1 {
                    "text-slate-200 font-medium"
                } else {
                    "text-slate-400"
                };
                let _ = write!(
                    crumbs,
                    r#"<span class="mx-2 text-slate-500">/</span><span class="{}">{}</span>"#,
                    class,
                    html_escape(seg)
                );
            } else {
                let _ = write!(
                    crumbs,
                    r#"<span class="mx-2 text-slate-500">/</span><a href="/ui/{}/{}" class="text-blue-400 hover:text-blue-300">{}</a>"#,
                    registry_type,
                    crumb_path,
                    html_escape(seg)
                );
            }
        }
        crumbs
    } else {
        format!(
            r#"<a href="/ui/{reg}" class="text-blue-400 hover:text-blue-300">{title}</a><span class="mx-2 text-slate-500">/</span><span class="text-slate-200 font-medium">{name}</span>"#,
            reg = registry_type,
            title = registry_title,
            name = html_escape(name),
        )
    };

    let detail_title =
        if matches!(rt, Some(RegistryType::Raw | RegistryType::Cpan)) && name.contains('/') {
            html_escape(name.rsplit('/').next().unwrap_or(name))
        } else {
            html_escape(name)
        };

    // Total versions displayed in header
    let display_total = if detail.total_stable > 0 {
        detail.total_stable
    } else {
        detail.versions.len()
    };

    // JavaScript for per-version install command (NuGet-specific)
    let version_js = if rt == Some(RegistryType::Nuget) {
        format!(
            r##"<script>
document.querySelectorAll('.version-row').forEach(function(row) {{
    row.addEventListener('click', function() {{
        var ver = this.getAttribute('data-version');
        var cmd = 'dotnet add package {name} --version ' + ver + ' --source {base}/nuget/v3/index.json';
        var el = document.getElementById('install-cmd');
        if (el) {{ el.textContent = cmd; }}
        var btn = document.getElementById('copy-btn');
        if (btn) {{ btn.setAttribute('data-cmd', cmd); }}
        document.querySelectorAll('.version-row').forEach(function(r) {{ r.classList.remove('bg-slate-700/50'); }});
        this.classList.add('bg-slate-700/50');
    }});
}});
var copyBtn = document.getElementById('copy-btn');
if (copyBtn) {{ copyBtn.addEventListener('click', function() {{
    navigator.clipboard.writeText(this.getAttribute('data-cmd') || this.closest('.bg-\\[\\#1e293b\\]').querySelector('code').textContent);
}}); }}
</script>"##,
            name = html_escape(name),
            base = html_escape(base_url),
        )
    } else {
        String::new()
    };

    let metadata_panel = render_metadata_panel(&detail.metadata);

    let content = format!(
        r##"
        <div class="mb-6">
            <div class="flex items-center mb-2 text-sm">
                {breadcrumbs}
            </div>
            <div class="flex items-center">
                <svg class="w-6 h-6 md:w-8 md:h-8 mr-3 text-slate-400 flex-shrink-0" fill="currentColor" viewBox="0 0 24 24">{icon}</svg>
                <h1 class="text-xl md:text-2xl font-bold text-slate-200">{title}</h1>
            </div>
        </div>

        <div class="bg-[#1e293b] rounded-lg shadow-sm border border-slate-700 p-3 md:p-6 mb-6">
            <h2 class="text-lg font-semibold text-slate-200 mb-3">{install_label}</h2>
            <div class="flex items-center bg-slate-900 text-green-400 rounded-lg p-3 md:p-4 font-mono text-xs md:text-sm overflow-x-auto">
                <code id="install-cmd" class="flex-1 whitespace-nowrap">{cmd}</code>
                <button id="copy-btn" data-cmd="{cmd}" onclick="navigator.clipboard.writeText(this.getAttribute('data-cmd'))" class="ml-4 text-slate-400 hover:text-white transition-colors flex-shrink-0" title="Copy to clipboard">
                    <svg class="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                        <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M8 16H6a2 2 0 01-2-2V6a2 2 0 012-2h8a2 2 0 012 2v2m-6 12h8a2 2 0 002-2v-8a2 2 0 00-2-2h-8a2 2 0 00-2 2v8a2 2 0 002 2z"/>
                    </svg>
                </button>
            </div>
        </div>

        {metadata_panel}

        <div class="bg-[#1e293b] rounded-lg shadow-sm border border-slate-700 overflow-x-auto">
            <div class="px-3 md:px-6 py-4 border-b border-slate-700 flex items-center justify-between">
                <h2 class="text-lg font-semibold text-slate-200">{versions_label} ({total} {total_word})</h2>
                {prerelease}
            </div>
            <table class="w-full">
                <thead class="bg-slate-800 border-b border-slate-700">
                    <tr>
                        <th class="px-3 md:px-6 py-3 text-left text-xs font-semibold text-slate-400 uppercase tracking-wider">{col_version}</th>
                        <th class="px-3 md:px-6 py-3 text-left text-xs font-semibold text-slate-400 uppercase tracking-wider">{col_size}</th>
                        <th class="px-3 md:px-6 py-3 text-left text-xs font-semibold text-slate-400 uppercase tracking-wider hidden md:table-cell">{col_published}</th>
                    </tr>
                </thead>
                <tbody class="divide-y divide-slate-700">
                    {rows}
                </tbody>
            </table>
            {show_all}
        </div>
        {js}
    "##,
        breadcrumbs = breadcrumb_html,
        icon = icon,
        title = detail_title,
        install_label = _t.install_command,
        cmd = html_escape(&install_cmd),
        metadata_panel = metadata_panel,
        versions_label = if matches!(rt, Some(RegistryType::Raw | RegistryType::HuggingFace)) {
            _t.files
        } else if matches!(rt, Some(RegistryType::Rpm | RegistryType::Deb)) {
            _t.items
        } else {
            _t.versions
        },
        total = display_total,
        total_word = _t.total,
        prerelease = prerelease_toggle,
        col_version = if rt == Some(RegistryType::Raw) {
            _t.filename
        } else if rt == Some(RegistryType::HuggingFace) {
            // Hugging Face files are cached by content, named by their digest.
            _t.digest
        } else if matches!(rt, Some(RegistryType::Rpm | RegistryType::Deb)) {
            _t.items
        } else {
            _t.versions
        },
        col_size = _t.size,
        col_published = _t.published,
        rows = versions_rows,
        show_all = show_all_link,
        js = version_js,
    );

    layout_dark(
        &format!("{} - {}", name, registry_title),
        &content,
        Some(registry_type),
        "",
        lang,
        auth_enabled,
    )
}

/// Renders Composer package detail page: the versions NORA holds an archive of, each marked
/// as uploaded to NORA (hosted) or cached from an upstream
pub fn render_composer_detail(
    name: &str,
    detail: &ComposerDetail,
    lang: Lang,
    auth_enabled: bool,
) -> String {
    let t = get_translations(lang);
    let icon = get_registry_icon("composer");
    let registry_title = get_registry_title("composer");

    let versions_rows = if detail.versions.is_empty() {
        format!(
            r##"<tr><td colspan="4" class="px-6 py-8 text-center text-slate-500">{}</td></tr>"##,
            t.no_repos_found
        )
    } else {
        detail
            .versions
            .iter()
            .map(|v| {
                let source_badge = if v.hosted {
                    r#"<span class="px-1.5 py-0.5 text-xs font-medium text-blue-400 bg-blue-900/30 border border-blue-800 rounded">hosted</span>"#
                } else {
                    r#"<span class="px-1.5 py-0.5 text-xs font-medium text-green-400 bg-green-900/30 border border-green-800 rounded">cached</span>"#
                };
                format!(
                    r##"
                <tr class="hover:bg-slate-700 version-row" data-version="{ver}">
                    <td class="px-3 md:px-6 py-3 md:py-4">
                        <span class="font-mono text-sm bg-slate-700 text-slate-200 px-2 py-1 rounded">{ver}</span>
                    </td>
                    <td class="px-3 md:px-6 py-3 md:py-4">{badge}</td>
                    <td class="px-3 md:px-6 py-3 md:py-4 text-slate-400">{size}</td>
                    <td class="px-3 md:px-6 py-3 md:py-4 text-slate-500 text-sm hidden md:table-cell">{published}</td>
                </tr>
            "##,
                    ver = html_escape(&v.version),
                    badge = source_badge,
                    size = format_size(v.size),
                    published = html_escape(&v.published)
                )
            })
            .collect::<Vec<_>>()
            .join("")
    };

    // `vendor/package`: the vendor has no page of its own, so only the registry links back
    let breadcrumbs = match name.split_once('/') {
        Some((vendor, package)) => format!(
            r#"<a href="/ui/composer" class="text-blue-400 hover:text-blue-300">{}</a><span class="mx-2 text-slate-500">/</span><span class="text-slate-400">{}</span><span class="mx-2 text-slate-500">/</span><span class="text-slate-200 font-medium">{}</span>"#,
            registry_title,
            html_escape(vendor),
            html_escape(package)
        ),
        None => format!(
            r#"<a href="/ui/composer" class="text-blue-400 hover:text-blue-300">{}</a><span class="mx-2 text-slate-500">/</span><span class="text-slate-200 font-medium">{}</span>"#,
            registry_title,
            html_escape(name)
        ),
    };

    let install_cmd = format!("composer require {}", name);

    let content = format!(
        r##"
        <div class="mb-6">
            <div class="flex items-center mb-2 text-sm">
                {breadcrumbs}
            </div>
            <div class="flex items-center">
                <svg class="w-6 h-6 md:w-8 md:h-8 mr-3 text-slate-400 flex-shrink-0" fill="currentColor" viewBox="0 0 24 24">{icon}</svg>
                <h1 class="text-xl md:text-2xl font-bold text-slate-200">{title}</h1>
            </div>
        </div>

        <div class="bg-[#1e293b] rounded-lg shadow-sm border border-slate-700 p-3 md:p-6 mb-6">
            <h2 class="text-lg font-semibold text-slate-200 mb-3">{install_label}</h2>
            <div class="flex items-center bg-slate-900 text-green-400 rounded-lg p-3 md:p-4 font-mono text-xs md:text-sm overflow-x-auto">
                <code id="install-cmd" class="flex-1 whitespace-nowrap">{cmd}</code>
                <button id="copy-btn" data-cmd="{cmd}" onclick="navigator.clipboard.writeText(this.getAttribute('data-cmd'))" class="ml-4 text-slate-400 hover:text-white transition-colors flex-shrink-0" title="Copy to clipboard">
                    <svg class="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                        <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M8 16H6a2 2 0 01-2-2V6a2 2 0 012-2h8a2 2 0 012 2v2m-6 12h8a2 2 0 002-2v-8a2 2 0 00-2-2h-8a2 2 0 00-2 2v8a2 2 0 002 2z"/>
                    </svg>
                </button>
            </div>
        </div>

        <div class="bg-[#1e293b] rounded-lg shadow-sm border border-slate-700 overflow-x-auto">
            <div class="px-3 md:px-6 py-4 border-b border-slate-700 flex items-center justify-between">
                <h2 class="text-lg font-semibold text-slate-200">{versions_label} ({total} {total_word})</h2>
            </div>
            <table class="w-full">
                <thead class="bg-slate-800 border-b border-slate-700">
                    <tr>
                        <th class="px-3 md:px-6 py-3 text-left text-xs font-semibold text-slate-400 uppercase tracking-wider">{col_version}</th>
                        <th class="px-3 md:px-6 py-3 text-left text-xs font-semibold text-slate-400 uppercase tracking-wider">{col_source}</th>
                        <th class="px-3 md:px-6 py-3 text-left text-xs font-semibold text-slate-400 uppercase tracking-wider">{col_size}</th>
                        <th class="px-3 md:px-6 py-3 text-left text-xs font-semibold text-slate-400 uppercase tracking-wider hidden md:table-cell">{col_published}</th>
                    </tr>
                </thead>
                <tbody class="divide-y divide-slate-700">
                    {rows}
                </tbody>
            </table>
        </div>
    "##,
        breadcrumbs = breadcrumbs,
        icon = icon,
        title = html_escape(name),
        install_label = t.install_command,
        cmd = html_escape(&install_cmd),
        versions_label = t.versions,
        total = detail.versions.len(),
        total_word = t.total,
        col_version = t.versions,
        col_source = t.source,
        col_size = t.size,
        col_published = t.published,
        rows = versions_rows,
    );

    layout_dark(
        &format!("{} - {}", name, registry_title),
        &content,
        Some("composer"),
        "",
        lang,
        auth_enabled,
    )
}

/// Renders Maven artifact detail page
pub fn render_maven_detail(
    path: &str,
    detail: &MavenDetail,
    lang: Lang,
    auth_enabled: bool,
) -> String {
    let _t = get_translations(lang);
    let artifact_rows = if detail.artifacts.is_empty() {
        r##"<tr><td colspan="2" class="px-6 py-8 text-center text-slate-500">No artifacts found</td></tr>"##.to_string()
    } else {
        detail.artifacts.iter().map(|a| {
            let download_url = format!(
                "/maven2/{}/{}",
                encode_path(path),
                encode_uri_component(&a.filename)
            );
            format!(r##"
                <tr class="hover:bg-slate-700">
                    <td class="px-3 md:px-6 py-3 md:py-4">
                        <a href="{}" class="text-blue-400 hover:text-blue-300 font-mono text-sm">{}</a>
                    </td>
                    <td class="px-3 md:px-6 py-3 md:py-4 text-slate-400">{}</td>
                </tr>
            "##, html_escape(&download_url), html_escape(&a.filename), format_size(a.size))
        }).collect::<Vec<_>>().join("")
    };

    // Extract artifact name from path (last component before version)
    let parts: Vec<&str> = path.split('/').collect();
    let artifact_name = if parts.len() >= 2 {
        parts[parts.len() - 2]
    } else {
        path
    };

    let dep_cmd = format!(
        r#"<dependency>
    <groupId>{}</groupId>
    <artifactId>{}</artifactId>
    <version>{}</version>
</dependency>"#,
        parts[..parts.len().saturating_sub(2)].join("."),
        artifact_name,
        parts.last().unwrap_or(&"")
    );

    // Build breadcrumbs: Maven / com / example / webapp / 2.0.0
    let mut breadcrumbs =
        r#"<a href="/ui/maven" class="text-blue-400 hover:text-blue-300">Maven</a>"#.to_string();
    let segments: Vec<&str> = path.split('/').collect();
    for (i, seg) in segments.iter().enumerate() {
        let crumb_path = segments[..=i].join("/");
        if i == segments.len() - 1 {
            let _ = write!(
                breadcrumbs,
                r#"<span class="mx-2 text-slate-500">/</span><span class="text-slate-200 font-medium">{}</span>"#,
                html_escape(seg)
            );
        } else {
            let _ = write!(
                breadcrumbs,
                r#"<span class="mx-2 text-slate-500">/</span><a href="/ui/maven/{}" class="text-blue-400 hover:text-blue-300">{}</a>"#,
                encode_path(&crumb_path),
                html_escape(seg)
            );
        }
    }

    let content = format!(
        r##"
        <div class="mb-6">
            <div class="flex items-center mb-4 text-sm">{breadcrumbs}</div>
            <div class="flex items-center">
                <svg class="w-6 h-6 md:w-8 md:h-8 mr-3 text-slate-400 flex-shrink-0" fill="currentColor" viewBox="0 0 24 24">{icon}</svg>
                <h1 class="text-xl md:text-2xl font-bold text-slate-200">{title}</h1>
            </div>
        </div>

        <div class="bg-[#1e293b] rounded-lg shadow-sm border border-slate-700 p-3 md:p-6 mb-6">
            <h2 class="text-lg font-semibold text-slate-200 mb-3">Maven Dependency</h2>
            <pre class="bg-slate-900 text-green-400 rounded-lg p-3 md:p-4 font-mono text-xs md:text-sm overflow-x-auto">{dep_xml}</pre>
        </div>

        <div class="bg-[#1e293b] rounded-lg shadow-sm border border-slate-700 overflow-x-auto">
            <div class="px-3 md:px-6 py-4 border-b border-slate-700">
                <h2 class="text-lg font-semibold text-slate-200">Artifacts ({count} files)</h2>
            </div>
            <table class="w-full">
                <thead class="bg-slate-800 border-b border-slate-700">
                    <tr>
                        <th class="px-3 md:px-6 py-3 text-left text-xs font-semibold text-slate-400 uppercase tracking-wider">Filename</th>
                        <th class="px-3 md:px-6 py-3 text-left text-xs font-semibold text-slate-400 uppercase tracking-wider">Size</th>
                    </tr>
                </thead>
                <tbody class="divide-y divide-slate-700">
                    {rows}
                </tbody>
            </table>
        </div>
    "##,
        breadcrumbs = breadcrumbs,
        icon = icons::MAVEN,
        title = html_escape(path),
        dep_xml = html_escape(&dep_cmd),
        count = detail.artifacts.len(),
        rows = artifact_rows
    );

    layout_dark(
        &format!("{} - Maven", path),
        &content,
        Some("maven"),
        "",
        lang,
        auth_enabled,
    )
}

// ==================== Token Management Pages ====================

/// Renders the token management page
pub fn render_tokens_page(tokens: &[TokenListEntry], lang: Lang, auth_enabled: bool) -> String {
    let t = get_translations(lang);

    let token_list = render_token_list_fragment(tokens, lang);

    let content = format!(
        r##"
        <div class="mb-6">
            <h1 class="text-2xl font-bold text-slate-200 mb-1">{title}</h1>
            <p class="text-slate-400">{subtitle}</p>
        </div>

        <!-- Create Token Form -->
        <div class="bg-[#1e293b] rounded-lg border border-slate-700 p-6 mb-6">
            <h2 class="text-lg font-semibold text-slate-200 mb-4">{create_title}</h2>
            <form hx-post="/api/ui/tokens/create"
                  hx-target="#create-result"
                  hx-swap="innerHTML"
                  class="space-y-4">
                <div class="grid grid-cols-1 md:grid-cols-3 gap-4">
                    <div>
                        <label class="block text-sm font-medium text-slate-300 mb-1">{desc_label}</label>
                        <input type="text" name="description" placeholder="{desc_placeholder}"
                               class="w-full px-3 py-2 bg-slate-800 border border-slate-600 text-slate-200 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-500 placeholder-slate-500"
                               required>
                    </div>
                    <div>
                        <label class="block text-sm font-medium text-slate-300 mb-1">{role_label}</label>
                        <select name="role"
                                class="w-full px-3 py-2 bg-slate-800 border border-slate-600 text-slate-200 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-500">
                            <option value="read">Read</option>
                            <option value="write">Write</option>
                            <option value="admin">Admin</option>
                        </select>
                    </div>
                    <div>
                        <label class="block text-sm font-medium text-slate-300 mb-1">{ttl_label} ({ttl_days})</label>
                        <input type="number" name="ttl_days" value="90" min="1" max="3650"
                               class="w-full px-3 py-2 bg-slate-800 border border-slate-600 text-slate-200 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-500">
                    </div>
                </div>
                <button type="submit"
                        class="px-4 py-2 bg-blue-600 hover:bg-blue-700 text-white font-medium rounded-lg transition-colors">
                    {create_btn}
                </button>
            </form>
            <div id="create-result" class="mt-4"></div>
        </div>

        <!-- Token List -->
        <div class="bg-[#1e293b] rounded-lg border border-slate-700 overflow-hidden">
            <div class="px-6 py-4 border-b border-slate-700">
                <h2 class="text-lg font-semibold text-slate-200">{nav_tokens}</h2>
            </div>
            <div id="token-list"
                 hx-get="/api/ui/tokens/list"
                 hx-trigger="refreshTokens from:body"
                 hx-swap="innerHTML">
                {token_list}
            </div>
        </div>
    "##,
        title = t.token_management,
        subtitle = t.token_management_subtitle,
        create_title = t.token_create,
        desc_label = t.token_description,
        desc_placeholder = t.token_description_placeholder,
        role_label = t.token_role,
        ttl_label = t.token_ttl,
        ttl_days = t.token_ttl_days,
        create_btn = t.token_create,
        nav_tokens = t.nav_tokens,
        token_list = token_list,
    );

    layout_dark(
        t.token_management,
        &content,
        Some("tokens"),
        "",
        lang,
        auth_enabled,
    )
}

/// Renders the HTMX fragment shown after token creation (with raw token)
pub fn render_token_created_fragment(raw_token: &str, lang: Lang) -> String {
    let t = get_translations(lang);
    format!(
        r##"
        <div class="bg-green-900/30 border border-green-700 rounded-lg p-4">
            <div class="flex items-start">
                <svg class="w-5 h-5 text-green-400 mt-0.5 mr-3 flex-shrink-0" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                    <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M9 12l2 2 4-4m6 2a9 9 0 11-18 0 9 9 0 0118 0z"/>
                </svg>
                <div class="flex-1">
                    <p class="text-green-400 font-medium mb-2">{success}</p>
                    <div class="flex items-center bg-slate-900 rounded-lg p-3 font-mono text-sm text-slate-200">
                        <code class="flex-1 break-all">{token}</code>
                        <button onclick="navigator.clipboard.writeText('{token}'); this.textContent='OK'; setTimeout(() => this.textContent='{copy}', 2000)"
                                class="ml-3 px-3 py-1 bg-slate-700 hover:bg-slate-600 text-slate-300 rounded text-xs font-medium transition-colors flex-shrink-0">
                            {copy}
                        </button>
                    </div>
                    <p class="text-yellow-400 text-sm mt-2">{warning}</p>
                </div>
            </div>
        </div>
        <script>document.body.dispatchEvent(new Event('refreshTokens'));</script>
    "##,
        success = html_escape(t.token_created_success),
        token = html_escape(raw_token),
        copy = t.token_copy,
        warning = html_escape(t.token_created_warning),
    )
}

/// Renders the token list table body (HTMX fragment for refresh)
pub fn render_token_list_fragment(tokens: &[TokenListEntry], lang: Lang) -> String {
    let t = get_translations(lang);

    if tokens.is_empty() {
        return format!(
            r##"<div class="px-6 py-12 text-center text-slate-500">{}</div>"##,
            t.token_no_tokens
        );
    }

    // Sort: active tokens first, expired last
    let mut sorted_tokens: Vec<&TokenListEntry> = tokens.iter().collect();
    let now_ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    sorted_tokens.sort_by_key(|t| if t.expires_at <= now_ts { 1u8 } else { 0u8 });

    let rows: String = sorted_tokens
        .iter()
        .map(|token| {
            let role_badge = render_role_badge(&token.role);
            let description = token
                .description
                .as_deref()
                .unwrap_or("-");
            let (expires_text, is_expired) = format_expiry(token.expires_at);
            let expires_html = if is_expired {
                format!(r##"<span class="px-2 py-0.5 text-xs font-medium text-red-400 bg-red-900/30 border border-red-800 rounded">{}</span>"##, expires_text)
            } else {
                format!(r##"<span class="text-slate-400">{}</span>"##, expires_text)
            };
            let last_used = token
                .last_used
                .map(format_timestamp)
                .unwrap_or_else(|| t.token_never_used.to_string());
            let row_class = if is_expired {
                "border-b border-slate-700/50 opacity-60"
            } else {
                "border-b border-slate-700/50"
            };

            format!(
                r##"
                <tr class="{row_class}">
                    <td class="px-6 py-4 text-slate-300">{desc}</td>
                    <td class="px-6 py-4 text-slate-400">{user}</td>
                    <td class="px-6 py-4">{role}</td>
                    <td class="px-6 py-4 text-sm">{expires}</td>
                    <td class="px-6 py-4 text-slate-500 text-sm">{last_used}</td>
                    <td class="px-6 py-4">
                        <button hx-post="/api/ui/tokens/{file_id}/revoke"
                                hx-confirm="{confirm}"
                                hx-target="#token-list"
                                hx-swap="innerHTML"
                                class="px-3 py-1 text-xs font-medium text-red-400 hover:text-red-300 bg-red-900/20 hover:bg-red-900/40 border border-red-800 rounded transition-colors">
                            {revoke}
                        </button>
                    </td>
                </tr>
            "##,
                row_class = row_class,
                desc = html_escape(description),
                user = html_escape(&token.user),
                role = role_badge,
                expires = expires_html,
                last_used = last_used,
                file_id = html_escape(&token.file_id),
                confirm = html_escape(t.token_revoke_confirm),
                revoke = t.token_revoke,
            )
        })
        .collect();

    format!(
        r##"
        <table class="w-full">
            <thead class="bg-slate-800 border-b border-slate-700">
                <tr>
                    <th class="px-6 py-3 text-left text-xs font-semibold text-slate-400 uppercase tracking-wider">{}</th>
                    <th class="px-6 py-3 text-left text-xs font-semibold text-slate-400 uppercase tracking-wider">{}</th>
                    <th class="px-6 py-3 text-left text-xs font-semibold text-slate-400 uppercase tracking-wider">{}</th>
                    <th class="px-6 py-3 text-left text-xs font-semibold text-slate-400 uppercase tracking-wider">{}</th>
                    <th class="px-6 py-3 text-left text-xs font-semibold text-slate-400 uppercase tracking-wider">{}</th>
                    <th class="px-6 py-3 text-left text-xs font-semibold text-slate-400 uppercase tracking-wider"></th>
                </tr>
            </thead>
            <tbody>
                {}
            </tbody>
        </table>
    "##,
        t.token_description, t.token_user, t.token_role, t.token_expires, t.token_last_used, rows,
    )
}

/// Renders a colored role badge
fn render_role_badge(role: &crate::tokens::Role) -> String {
    let (color, bg) = match role {
        crate::tokens::Role::Read => ("text-blue-400", "bg-blue-900/30 border-blue-800"),
        crate::tokens::Role::Write => ("text-green-400", "bg-green-900/30 border-green-800"),
        crate::tokens::Role::Admin => ("text-purple-400", "bg-purple-900/30 border-purple-800"),
    };
    format!(
        r##"<span class="px-2 py-0.5 text-xs font-medium {} {} border rounded">{}</span>"##,
        color, bg, role
    )
}

/// Returns SVG icon path for the registry type
fn get_registry_icon(registry_type: &str) -> &'static str {
    match RegistryType::from_str_opt(registry_type) {
        Some(RegistryType::Docker) => icons::DOCKER,
        Some(RegistryType::Maven) => icons::MAVEN,
        Some(RegistryType::Npm) => icons::NPM,
        Some(RegistryType::Cargo) => icons::CARGO,
        Some(RegistryType::PyPI) => icons::PYPI,
        Some(RegistryType::Go) => icons::GO,
        Some(RegistryType::Raw) => icons::RAW,
        Some(RegistryType::Gems) => icons::GEMS,
        Some(RegistryType::Terraform) => icons::TERRAFORM,
        Some(RegistryType::Ansible) => icons::ANSIBLE,
        Some(RegistryType::Nuget) => icons::NUGET,
        Some(RegistryType::PubDart) => icons::PUB,
        Some(RegistryType::Conan) => icons::CONAN,
        Some(RegistryType::Rpm) => icons::RPM,
        Some(RegistryType::Deb) => icons::DEB,
        Some(RegistryType::Cpan) => icons::CPAN,
        Some(RegistryType::Composer) => icons::COMPOSER,
        Some(RegistryType::HuggingFace) => icons::HF,
        None => {
            r#"<path fill="currentColor" d="M10 4H4c-1.1 0-1.99.9-1.99 2L2 18c0 1.1.9 2 2 2h16c1.1 0 2-.9 2-2V8c0-1.1-.9-2-2-2h-8l-2-2z"/>"#
        }
    }
}

fn get_registry_title(registry_type: &str) -> &'static str {
    match RegistryType::from_str_opt(registry_type) {
        Some(RegistryType::Docker) => "Docker Registry",
        Some(RegistryType::Maven) => "Maven Repository",
        Some(RegistryType::Npm) => "npm Registry",
        Some(RegistryType::Cargo) => "Cargo Registry",
        Some(RegistryType::PyPI) => "PyPI Repository",
        Some(RegistryType::Go) => "Go Modules",
        Some(RegistryType::Raw) => "Raw Storage",
        Some(RegistryType::Gems) => "RubyGems",
        Some(RegistryType::Terraform) => "Terraform Registry",
        Some(RegistryType::Ansible) => "Ansible Galaxy",
        Some(RegistryType::Nuget) => "NuGet Gallery",
        Some(RegistryType::PubDart) => "pub.dev",
        Some(RegistryType::Conan) => "Conan (C/C++)",
        Some(RegistryType::Rpm) => "RPM (yum/dnf)",
        Some(RegistryType::Deb) => "Debian (APT)",
        Some(RegistryType::Cpan) => "CPAN",
        Some(RegistryType::Composer) => "Composer (PHP)",
        Some(RegistryType::HuggingFace) => "Hugging Face Hub",
        None => "Registry",
    }
}

/// Renders a metadata panel for package detail pages.
/// Returns empty string if no metadata fields are populated.
fn render_metadata_panel(meta: &PackageMetadata) -> String {
    if !meta.has_any() {
        return String::new();
    }

    let mut inner = String::new();

    // Description
    if let Some(ref desc) = meta.description {
        let _ = write!(
            inner,
            r#"<p class="text-slate-300 mb-3">{}</p>"#,
            html_escape(desc)
        );
    }

    // Info grid: license, author, homepage, repository
    let mut info_items = Vec::new();

    if let Some(ref license) = meta.license {
        info_items.push(format!(
            r#"<span class="text-slate-500">License:</span> <span class="text-slate-300">{}</span>"#,
            html_escape(license)
        ));
    }

    if let Some(ref author) = meta.author {
        info_items.push(format!(
            r#"<span class="text-slate-500">Author:</span> <span class="text-slate-300">{}</span>"#,
            html_escape(author)
        ));
    }

    if let Some(ref homepage) = meta.homepage {
        if let Some(safe_url) = sanitize_href(homepage) {
            info_items.push(format!(
                r#"<span class="text-slate-500">Homepage:</span> <a href="{}" class="text-blue-400 hover:text-blue-300" target="_blank" rel="noopener">{}</a>"#,
                html_escape(safe_url),
                html_escape(safe_url)
            ));
        } else {
            info_items.push(format!(
                r#"<span class="text-slate-500">Homepage:</span> <span class="text-slate-300">{}</span>"#,
                html_escape(homepage)
            ));
        }
    }

    if let Some(ref repo) = meta.repository {
        if let Some(safe_url) = sanitize_href(repo) {
            info_items.push(format!(
                r#"<span class="text-slate-500">Repository:</span> <a href="{}" class="text-blue-400 hover:text-blue-300" target="_blank" rel="noopener">{}</a>"#,
                html_escape(safe_url),
                html_escape(safe_url)
            ));
        } else {
            info_items.push(format!(
                r#"<span class="text-slate-500">Repository:</span> <span class="text-slate-300">{}</span>"#,
                html_escape(repo)
            ));
        }
    }

    if !info_items.is_empty() {
        inner.push_str(r#"<div class="grid gap-1 text-sm">"#);
        for item in &info_items {
            let _ = write!(inner, r#"<div>{}</div>"#, item);
        }
        inner.push_str("</div>");
    }

    format!(
        r##"<div class="bg-[#1e293b] rounded-lg shadow-sm border border-slate-700 p-3 md:p-6 mb-6">{}</div>"##,
        inner
    )
}

/// A `/`-separated path with each segment URL-encoded, for a link built from a stored path:
/// a quote, angle bracket or ampersand in a name can never reach the attribute it goes in.
pub fn encode_path(path: &str) -> String {
    path.split('/')
        .map(encode_uri_component)
        .collect::<Vec<_>>()
        .join("/")
}

/// Simple URL encoding for path components
pub fn encode_uri_component(s: &str) -> String {
    let mut result = String::new();
    for c in s.chars() {
        match c {
            'a'..='z' | 'A'..='Z' | '0'..='9' | '-' | '_' | '.' | '~' => result.push(c),
            _ => {
                for byte in c.to_string().as_bytes() {
                    let _ = write!(result, "%{:02X}", byte);
                }
            }
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::api::PackageDetail;

    /// The dashboard's "time ago", as NORA 1.4.5 worded it (#1282).
    #[test]
    fn activity_is_aged_as_before() {
        let at = |s, n| UtcTime::from_unix(s, n).unwrap();
        let event = at(1_700_000_000, 500_000_000);
        for (now, expected) in [
            (at(1_700_000_000, 0), "just now"),
            (at(1_699_000_000, 0), "just now"),
            (at(1_700_000_060, 499_999_999), "just now"),
            (at(1_700_000_060, 500_000_000), "1 min ago"),
            (at(1_700_000_120, 500_000_000), "2 mins ago"),
            (at(1_700_003_600, 499_999_999), "59 mins ago"),
            (at(1_700_003_600, 500_000_000), "1 hour ago"),
            (at(1_700_007_200, 500_000_000), "2 hours ago"),
            (at(1_700_086_400, 500_000_000), "1 day ago"),
            (at(1_700_172_800, 500_000_000), "2 days ago"),
        ] {
            assert_eq!(relative_time(event, now), expected, "{event} .. {now}");
        }
    }

    /// Every name the UI renders — a path segment, an entry, a file, a tag, a version, package
    /// metadata — reaches the page escaped, in attributes as in text: no quote or angle bracket
    /// of it survives raw, so none can close an attribute or open an element.
    #[test]
    fn a_hostile_name_never_reaches_a_page_raw() {
        use crate::ui::api::{ComposerVersion, MavenArtifact, TagInfo, VersionInfo};
        const H: &str = "h\"q'l<g>t";
        let entry = |name: String, is_file| RepoInfo {
            name,
            versions: 1,
            size: 1,
            updated: H.into(),
            is_file,
            ..Default::default()
        };
        let entries = vec![entry(H.into(), false), entry(format!("{H}.bin"), true)];
        let path = format!("a/{H}/b");
        let tag = TagInfo {
            name: H.into(),
            size: 1,
            created: H.into(),
            downloads: 0,
            last_pulled: Some(H.into()),
            os: H.into(),
            arch: H.into(),
            layers_count: 1,
            pull_command: format!("docker pull nora/{H}"),
        };
        let package = PackageDetail {
            versions: vec![VersionInfo {
                version: H.into(),
                size: 1,
                published: H.into(),
                cached: false,
                annotations: nora_registry::annotations::Annotations::default(),
            }],
            prerelease_count: 0,
            total_stable: 1,
            metadata: PackageMetadata {
                description: Some(H.into()),
                license: Some(H.into()),
                author: Some(H.into()),
                homepage: None,
                repository: None,
                keywords: vec![H.into()],
            },
        };
        let composer = ComposerDetail {
            versions: vec![ComposerVersion {
                version: H.into(),
                size: 1,
                published: H.into(),
                hosted: true,
            }],
        };
        let maven = MavenDetail {
            artifacts: vec![MavenArtifact {
                filename: format!("{H}.jar"),
                size: 1,
            }],
        };
        let pages = [
            (
                "list",
                render_registry_list_paginated(
                    "maven",
                    "Maven",
                    &entries,
                    1,
                    50,
                    2,
                    Lang::En,
                    false,
                ),
            ),
            (
                "raw dir",
                render_raw_dir(&path, &entries, 2, Lang::En, false),
            ),
            (
                "maven dir",
                render_maven_dir(&path, &entries, 2, Lang::En, false),
            ),
            ("go dir", render_go_dir(&path, &entries, 2, Lang::En, false)),
            (
                "ansible dir",
                render_ansible_dir(&path, &entries, 2, Lang::En, false),
            ),
            (
                "cpan dir",
                render_cpan_dir(&path, &entries, 2, Lang::En, false),
            ),
            (
                "maven detail",
                render_maven_detail(&path, &maven, Lang::En, false),
            ),
            (
                "docker detail",
                render_docker_detail(
                    &format!("lib/{H}"),
                    &DockerDetail { tags: vec![tag] },
                    "",
                    Lang::En,
                    "http://nora",
                    false,
                ),
            ),
            (
                "package detail",
                render_package_detail("npm", H, &package, Lang::En, "http://nora", false),
            ),
            (
                "composer detail",
                render_composer_detail(&format!("{H}/{H}"), &composer, Lang::En, false),
            ),
            ("activity", render_activity_row(H, "PULL", H, H, H)),
        ];
        let raw: Vec<String> = pages
            .iter()
            .flat_map(|(page, html)| {
                ["h\"q", "q'l", "l<g", "g>t"]
                    .into_iter()
                    .flat_map(move |part| html.match_indices(part).map(move |(i, _)| (part, i)))
                    .map(move |(part, i)| {
                        let from = html.floor_char_boundary(i.saturating_sub(70));
                        format!("{page}: {part:?} in …{}", &html[from..i + part.len()])
                    })
            })
            .collect();
        assert!(raw.is_empty(), "reached a page raw: {raw:#?}");
        // A link is followed from an attribute, never evaluated as script source.
        for (page, html) in &pages {
            assert!(!html.contains("window.location='"), "{page}");
        }
        // And it leads where the name is: every segment URL-encoded.
        let enc = "h%22q%27l%3Cg%3Et";
        let links = [
            ("maven dir", format!("href=\"/ui/maven/a/{enc}/b/{enc}\"")),
            ("go dir", format!("href=\"/ui/go/a/{enc}/b/{enc}\"")),
            (
                "ansible dir",
                format!("href=\"/ui/ansible/a/{enc}/b/{enc}\""),
            ),
            ("maven dir", format!("href=\"/ui/maven/a/{enc}\"")),
            (
                "maven detail",
                format!("href=\"/maven2/a/{enc}/b/{enc}.jar\""),
            ),
        ];
        for (page, link) in links {
            let html = &pages.iter().find(|(p, _)| *p == page).unwrap().1;
            assert!(html.contains(&link), "{page}: no {link}");
        }
    }

    fn empty_detail() -> PackageDetail {
        PackageDetail {
            versions: vec![],
            prerelease_count: 0,
            total_stable: 0,
            metadata: PackageMetadata::default(),
        }
    }

    // The hierarchical browsers (Maven/Go) must carry the same search contract
    // as the flat-list pages: a `name="q"` input wired to the registry's search
    // endpoint and a `#repo-table-body` target. They previously lacked both,
    // so HTMX search did not work and the UI contract failed.
    #[test]
    fn maven_dir_has_search_form_and_table_body() {
        let html = render_maven_dir("", &[], 0, Lang::En, false);
        assert!(
            html.contains("name=\"q\""),
            "maven page missing search input"
        );
        assert!(
            html.contains("id=\"repo-table-body\""),
            "maven page missing #repo-table-body"
        );
        assert!(
            html.contains("/api/ui/maven/search"),
            "maven search not wired to its endpoint"
        );
    }

    #[test]
    fn go_dir_has_search_form_and_table_body() {
        let html = render_go_dir("", &[], 0, Lang::En, false);
        assert!(html.contains("name=\"q\""), "go page missing search input");
        assert!(
            html.contains("id=\"repo-table-body\""),
            "go page missing #repo-table-body"
        );
        assert!(
            html.contains("/api/ui/go/search"),
            "go search not wired to its endpoint"
        );
    }

    #[test]
    fn test_package_detail_uses_public_url() {
        let base_url = "https://registry.example.com";
        let html = render_package_detail(
            "pypi",
            "requests",
            &empty_detail(),
            Lang::En,
            base_url,
            false,
        );
        assert!(
            html.contains("https://registry.example.com/simple"),
            "PyPI install command must use public_url"
        );
        assert!(
            !html.contains("127.0.0.1"),
            "Must not contain hardcoded localhost"
        );

        let html =
            render_package_detail("npm", "lodash", &empty_detail(), Lang::En, base_url, false);
        assert!(
            html.contains("https://registry.example.com/npm"),
            "npm install command must use public_url"
        );

        let html = render_package_detail(
            "go",
            "github.com/foo/bar",
            &empty_detail(),
            Lang::En,
            base_url,
            false,
        );
        assert!(
            html.contains("https://registry.example.com/go"),
            "Go proxy command must use public_url"
        );

        let html =
            render_package_detail("raw", "myfiles", &empty_detail(), Lang::En, base_url, false);
        assert!(
            html.contains("https://registry.example.com/raw"),
            "Raw download command must use public_url"
        );

        let html = render_package_detail(
            "cpan",
            "H/HI/HIDEAKIO/Module-Build-XSUtil",
            &empty_detail(),
            Lang::En,
            base_url,
            false,
        );
        assert!(
            html.contains("cpanm --from https://registry.example.com/cpan Module::Build::XSUtil"),
            "CPAN install command must use public_url and a module name"
        );
    }

    fn composer_version(version: &str, hosted: bool) -> crate::ui::api::ComposerVersion {
        crate::ui::api::ComposerVersion {
            version: version.to_string(),
            size: 2048,
            published: "2026-11-12 10:00".to_string(),
            hosted,
        }
    }

    #[test]
    fn composer_detail_names_the_package_and_each_versions_source() {
        let detail = ComposerDetail {
            versions: vec![
                composer_version("1.2.0", true),
                composer_version("dev-main", false),
            ],
        };
        let html = render_composer_detail("acme/greeter", &detail, Lang::En, false);
        assert!(
            html.contains(
                r#"<code id="install-cmd" class="flex-1 whitespace-nowrap">composer require acme/greeter</code>"#
            ),
            "the install command is composer require, with the package name"
        );
        assert!(
            html.contains(
                r#"<h1 class="text-xl md:text-2xl font-bold text-slate-200">acme/greeter</h1>"#
            ),
            "the title is the whole package name"
        );
        assert!(
            html.contains(r#"<a href="/ui/composer" class="text-blue-400 hover:text-blue-300">Composer (PHP)</a>"#),
            "the registry links back to the list"
        );
        let row = |version: &str| {
            let marker = format!(r#"version-row" data-version="{version}""#);
            let start = html
                .find(&marker)
                .unwrap_or_else(|| panic!("no row for {version}"));
            let end = html[start..]
                .find("</tr>")
                .map_or(html.len(), |e| start + e);
            html[start..end].to_string()
        };
        assert!(row("1.2.0").contains(">hosted<") && !row("1.2.0").contains(">cached<"));
        assert!(row("dev-main").contains(">cached<") && !row("dev-main").contains(">hosted<"));
        assert!(row("1.2.0").contains("2.0 KB") && row("1.2.0").contains("2026-11-12 10:00"));
        for header in ["Versions", "Source", "Size", "Published"] {
            assert!(
                html.contains(&format!(">{header}</th>")),
                "no {header} column"
            );
        }
        assert!(html.contains("(2 total)"));
    }

    #[test]
    fn composer_detail_without_versions_says_so() {
        let html = render_composer_detail(
            "acme/greeter",
            &ComposerDetail { versions: vec![] },
            Lang::En,
            false,
        );
        assert!(html.contains("No repositories found"));
        assert!(!html.contains("version-row"));
        assert!(html.contains("(0 total)"));
    }

    #[test]
    fn test_package_detail_fallback_url() {
        let base_url = "http://0.0.0.0:4000";
        let html =
            render_package_detail("pypi", "flask", &empty_detail(), Lang::En, base_url, false);
        assert!(
            html.contains("http://0.0.0.0:4000/simple"),
            "Must use fallback host:port when public_url is not set"
        );
    }

    #[test]
    fn test_docker_detail_strips_scheme() {
        let detail = super::super::api::DockerDetail { tags: vec![] };

        let html = render_docker_detail(
            "myapp",
            &detail,
            "",
            Lang::En,
            "https://registry.example.com",
            false,
        );
        assert!(
            html.contains("docker pull registry.example.com/myapp"),
            "Docker pull must strip https:// scheme"
        );
        assert!(
            !html.contains("https://registry.example.com/myapp"),
            "Docker pull must not include scheme"
        );

        let html = render_docker_detail(
            "myapp",
            &detail,
            "",
            Lang::En,
            "http://localhost:4000",
            false,
        );
        assert!(
            html.contains("docker pull localhost:4000/myapp"),
            "Docker pull must strip http:// scheme"
        );
    }

    #[test]
    fn test_trailing_slash_no_double_slash() {
        let base_url = "https://registry.example.com";
        let html = render_package_detail("pypi", "pkg", &empty_detail(), Lang::En, base_url, false);
        assert!(
            !html.contains("com//simple"),
            "Must not produce double slashes"
        );
    }

    #[test]
    fn test_render_tokens_page_empty() {
        let html = render_tokens_page(&[], Lang::En, true);
        assert!(html.contains("Token Management"));
        assert!(html.contains("No tokens yet"));
        assert!(html.contains("/api/ui/tokens/create"));
    }

    #[test]
    fn test_render_role_badge() {
        let badge = render_role_badge(&crate::tokens::Role::Admin);
        assert!(badge.contains("purple"));
        assert!(badge.contains("admin"));
    }

    #[test]
    fn test_render_token_created_fragment() {
        let html = render_token_created_fragment("nra_test_token_123", Lang::En);
        assert!(html.contains("nra_test_token_123"));
        assert!(html.contains("refreshTokens"));
        assert!(html.contains("Copy"));
    }

    #[test]
    fn test_raw_root_file_install_command() {
        let base_url = "https://registry.example.com";

        // Root-level file: single version whose name equals the group
        let detail = PackageDetail {
            versions: vec![crate::ui::api::VersionInfo {
                version: "myfile.txt".to_string(),
                size: 42,
                published: "2026-04-29".to_string(),
                cached: true,
                annotations: nora_registry::annotations::Annotations::default(),
            }],
            prerelease_count: 0,
            total_stable: 0,
            metadata: PackageMetadata::default(),
        };
        let html = render_package_detail("raw", "myfile.txt", &detail, Lang::En, base_url, false);
        assert!(
            html.contains("curl -O https://registry.example.com/raw/myfile.txt"),
            "Root-level raw file must have direct download URL"
        );
        assert!(
            !html.contains("/raw/myfile.txt/"),
            "Root-level raw file must NOT have trailing slash or /<file>"
        );

        // Subdirectory group: multiple files or version != name
        let subdir_detail = PackageDetail {
            versions: vec![
                crate::ui::api::VersionInfo {
                    version: "a.txt".to_string(),
                    size: 10,
                    published: "2026-04-29".to_string(),
                    cached: true,
                    annotations: nora_registry::annotations::Annotations::default(),
                },
                crate::ui::api::VersionInfo {
                    version: "b.txt".to_string(),
                    size: 20,
                    published: "2026-04-29".to_string(),
                    cached: true,
                    annotations: nora_registry::annotations::Annotations::default(),
                },
            ],
            prerelease_count: 0,
            total_stable: 0,
            metadata: PackageMetadata::default(),
        };
        let html =
            render_package_detail("raw", "subdir", &subdir_detail, Lang::En, base_url, false);
        assert!(
            html.contains("curl -O https://registry.example.com/raw/subdir/&lt;file&gt;"),
            "Subdirectory raw group must show <file> placeholder (HTML-escaped)"
        );
    }

    #[test]
    fn test_xss_escape_in_install_cmd() {
        let base_url = "https://registry.example.com";
        let xss_payload = r#""><script>alert(1)</script>"#;

        // Generic detail — npm
        let html = render_package_detail(
            "npm",
            xss_payload,
            &empty_detail(),
            Lang::En,
            base_url,
            false,
        );
        assert!(
            !html.contains("<script>alert(1)</script>"),
            "XSS payload must be escaped in npm install command"
        );
        assert!(
            html.contains("&lt;script&gt;"),
            "XSS payload must appear as escaped HTML entities"
        );

        // Generic detail — pypi
        let html = render_package_detail(
            "pypi",
            xss_payload,
            &empty_detail(),
            Lang::En,
            base_url,
            false,
        );
        assert!(
            !html.contains("<script>alert(1)</script>"),
            "XSS payload must be escaped in pypi install command"
        );

        // Docker detail
        let docker_detail = super::super::api::DockerDetail { tags: vec![] };
        let html = render_docker_detail(xss_payload, &docker_detail, "", Lang::En, base_url, false);
        assert!(
            !html.contains("<script>alert(1)</script>"),
            "XSS payload must be escaped in docker pull command"
        );
        assert!(
            html.contains("&lt;script&gt;"),
            "Docker pull command must contain escaped entities"
        );

        // Docker: quote-based injection via data-cmd (defence-in-depth)
        let quote_payload = "img');alert(document.cookie);//";
        let html =
            render_docker_detail(quote_payload, &docker_detail, "", Lang::En, base_url, false);
        // Single quotes must be escaped as &#39; in data-cmd attribute
        assert!(
            html.contains("&#39;"),
            "Single quotes must be HTML-escaped in data-cmd attribute"
        );
        assert!(
            html.contains("data-cmd="),
            "Docker template must use data-cmd attribute pattern"
        );
        // Must not have inline writeText('...') with direct interpolation
        assert!(
            !html.contains("writeText('docker pull"),
            "Docker template must not use inline JS string interpolation"
        );
    }

    #[test]
    fn raw_annotations_render_as_escaped_chips_under_the_file_name() {
        let annotations = nora_registry::annotations::Annotations::try_from_pairs([(
            "commit".to_string(),
            "<b>abc</b>".to_string(),
        )])
        .unwrap();
        let detail = PackageDetail {
            versions: vec![crate::ui::api::VersionInfo {
                version: "f.bin".to_string(),
                size: 1,
                published: "2026-10-19".to_string(),
                cached: true,
                annotations,
            }],
            ..empty_detail()
        };
        let html = render_package_detail("raw", "dir", &detail, Lang::En, "https://x", false);
        assert!(html.contains("commit=&lt;b&gt;abc&lt;/b&gt;"), "{html}");
        assert!(!html.contains("<b>abc</b>"));
    }
}
