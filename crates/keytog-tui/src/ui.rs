//! Ratatui rendering for [`TuiApp`], targeting `80x24` and larger terminals.

use keytog_app::commands::RevocationScope;
use keytog_app::{DenialReason, StorageLocationView, ZoneAccessLevel};
use keytog_core::beta_access::Zone;
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Cell, Clear, Paragraph, Row, Table, Wrap};

use crate::app::{Pane, PublishModalState, RevokeModalState, TuiApp, ZONES};

/// Renders the full [`TuiApp`] interface into `frame`.
pub fn render(frame: &mut Frame<'_>, app: &TuiApp) {
    let narrow = frame.area().width < 80;
    let root = Layout::default()
        .direction(Direction::Vertical)
        .constraints(if narrow {
            [
                Constraint::Length(4),
                Constraint::Length(6),
                Constraint::Min(8),
                Constraint::Length(2),
            ]
        } else {
            [
                Constraint::Length(4),
                Constraint::Length(7),
                Constraint::Min(10),
                Constraint::Length(2),
            ]
        })
        .split(frame.area());

    render_header(frame, root[0], app);
    render_matrix(frame, root[1], app);

    if app.active_pane() == Pane::Recovery {
        render_recovery(frame, root[2], app);
    } else if narrow {
        let stacked = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
            .split(root[2]);
        render_zone(frame, stacked[0], app);
        render_item(frame, stacked[1], app);
    } else {
        let bottom = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
            .split(root[2]);
        render_zone(frame, bottom[0], app);
        render_item(frame, bottom[1], app);
    }

    render_footer(frame, root[3]);

    if let Some(modal) = app.publish_modal() {
        render_publish_modal(frame, modal);
    } else if let Some(modal) = app.revoke_modal() {
        render_revoke_modal(frame, modal);
    }
}

fn pane_block(title: &str, active: bool) -> Block<'_> {
    let style = if active {
        Style::default()
            .fg(Color::Cyan)
            .add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(Color::DarkGray)
    };
    Block::default()
        .title(title)
        .borders(Borders::ALL)
        .border_style(style)
}

fn render_header(frame: &mut Frame<'_>, area: Rect, app: &TuiApp) {
    let (vault_id, revision, selected) = match app.matrix() {
        Some(m) => (
            m.vault_id.as_str(),
            m.revision,
            m.selected_account.as_deref().unwrap_or("(none)"),
        ),
        None => ("(loading)", 0, "(none)"),
    };

    let line1 = Line::from(vec![
        Span::styled("Vault: ", Style::default().add_modifier(Modifier::BOLD)),
        Span::raw(vault_id),
        Span::raw(" | "),
        Span::styled("Rev: ", Style::default().add_modifier(Modifier::BOLD)),
        Span::raw(revision.to_string()),
        Span::raw(" | "),
        Span::styled("Account: ", Style::default().add_modifier(Modifier::BOLD)),
        Span::raw(selected),
    ]);

    let line2 = if let Some(banner) = app.offline_banner() {
        Line::from(Span::styled(
            banner,
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        ))
    } else if let Some(reason) = app.denial_banner() {
        Line::from(Span::styled(
            format!("Denied: {}", reason.explanation()),
            Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
        ))
    } else if let Some(msg) = app.status_message() {
        Line::from(Span::styled(msg, Style::default().fg(Color::Green)))
    } else {
        Line::from(Span::styled(
            "Authority reachable",
            Style::default().fg(Color::Green),
        ))
    };

    let header = Paragraph::new(vec![line1, line2])
        .block(Block::default().title("keytog beta").borders(Borders::ALL))
        .wrap(Wrap { trim: true });
    frame.render_widget(header, area);
}

fn render_matrix(frame: &mut Frame<'_>, area: Rect, app: &TuiApp) {
    let block = pane_block("1: Account Matrix", app.active_pane() == Pane::Matrix);
    let Some(matrix) = app.matrix() else {
        frame.render_widget(Paragraph::new("No matrix loaded.").block(block), area);
        return;
    };

    let header = Row::new(vec![
        Cell::from("Account"),
        Cell::from("Pub"),
        Cell::from("Res"),
        Cell::from("Cas"),
        Cell::from("Keep"),
        Cell::from("Role"),
    ])
    .style(Style::default().add_modifier(Modifier::BOLD));

    let rows: Vec<Row<'_>> = matrix
        .rows
        .iter()
        .enumerate()
        .map(|(idx, row)| {
            let is_cursor = idx == app.selected_account_idx();
            let is_active = matrix.selected_account.as_deref() == Some(row.account.as_str());
            let prefix = match (is_cursor, is_active) {
                (true, true) => ">*",
                (true, false) => "> ",
                (false, true) => " *",
                (false, false) => "  ",
            };
            let acct_label = format!("{prefix}{}", row.account);
            let mut roles = String::new();
            if row.is_principal {
                roles.push('P');
            }
            if row.is_delegate {
                roles.push('D');
            }
            if row.is_publisher {
                roles.push('W');
            }
            if roles.is_empty() {
                roles.push('-');
            }
            let style = if is_cursor {
                Style::default().add_modifier(Modifier::REVERSED)
            } else {
                Style::default()
            };
            Row::new(vec![
                Cell::from(acct_label),
                Cell::from(level_label(row.town_public)),
                Cell::from(level_label(row.town_restricted)),
                Cell::from(level_label(row.castle)),
                Cell::from(level_label(row.keep)),
                Cell::from(roles),
            ])
            .style(style)
        })
        .collect();

    let col_constraints = if area.width < 80 {
        [
            Constraint::Min(18),
            Constraint::Length(6),
            Constraint::Length(7),
            Constraint::Length(6),
            Constraint::Length(7),
            Constraint::Length(4),
        ]
    } else {
        [
            Constraint::Min(31),
            Constraint::Length(7),
            Constraint::Length(9),
            Constraint::Length(7),
            Constraint::Length(10),
            Constraint::Length(4),
        ]
    };

    let table = Table::new(rows, col_constraints)
        .header(header)
        .block(block);

    frame.render_widget(table, area);
}

fn render_zone(frame: &mut Frame<'_>, area: Rect, app: &TuiApp) {
    let block = pane_block("2: Zone Inspector", app.active_pane() == Pane::Zone);
    let mut lines: Vec<Line<'_>> = Vec::new();

    let tabs: Vec<Span<'_>> = ZONES
        .iter()
        .map(|&z| {
            let label = short_zone_name(z);
            if z == app.selected_zone() {
                Span::styled(
                    format!("[{label}] "),
                    Style::default()
                        .fg(Color::Cyan)
                        .add_modifier(Modifier::BOLD),
                )
            } else {
                Span::raw(format!("{label} "))
            }
        })
        .collect();
    lines.push(Line::from(tabs));

    if let Some(zone) = app.zone_view() {
        lines.push(Line::from(format!(
            "Loc: {}",
            format_storage_location(&zone.storage_location)
        )));
        let actions = if zone.allowed_actions.is_empty() {
            "none".to_owned()
        } else {
            zone.allowed_actions.join(",")
        };
        lines.push(Line::from(format!(
            "Fenced: {} | Act: {actions}",
            zone.fenced
        )));
        if let Some(reason) = zone.denial {
            lines.push(Line::from(Span::styled(
                format!("Denied: {}", reason.explanation()),
                Style::default().fg(Color::Red),
            )));
        }
        if zone.items.is_empty() {
            lines.push(Line::from("Items: (none)"));
        } else {
            for (idx, item) in zone.items.iter().enumerate() {
                let marker = if idx == app.selected_item_idx() {
                    ">"
                } else {
                    " "
                };
                let style = if idx == app.selected_item_idx() {
                    Style::default().add_modifier(Modifier::REVERSED)
                } else {
                    Style::default()
                };
                lines.push(Line::from(Span::styled(
                    format!(
                        "{marker} {} (r{})",
                        shorten_id(&item.object_id),
                        item.revision
                    ),
                    style,
                )));
            }
        }
    } else {
        lines.push(Line::from("Loading zone..."));
    }

    let widget = Paragraph::new(lines).block(block).wrap(Wrap { trim: true });
    frame.render_widget(widget, area);
}

fn render_item(frame: &mut Frame<'_>, area: Rect, app: &TuiApp) {
    let block = pane_block("3: Item Viewer", app.active_pane() == Pane::Item);
    let mut lines: Vec<Line<'_>> = Vec::new();

    if let Some(open) = app.open_item() {
        let detail = open.detail();
        lines.push(Line::from(format!(
            "ID: {} (r{})",
            shorten_id(&detail.object_id),
            detail.revision
        )));
        lines.push(Line::from(format!("Audience: {}", detail.audience_label)));
        if let Some(readers) = &detail.readers {
            lines.push(Line::from(format!("Readers: {}", readers.join(", "))));
        }
        lines.push(Line::from("---"));
        for line in open.plaintext().lines() {
            lines.push(Line::from(line.to_owned()));
        }
    } else {
        lines.push(Line::from("No item open."));
        if let Some(reason) = app.denial_banner() {
            lines.push(Line::from(Span::styled(
                reason.explanation(),
                Style::default().fg(Color::Red),
            )));
        }
    }

    let widget = Paragraph::new(lines)
        .block(block)
        .wrap(Wrap { trim: true })
        .scroll((app.item_scroll(), 0));
    frame.render_widget(widget, area);
}

fn render_recovery(frame: &mut Frame<'_>, area: Rect, app: &TuiApp) {
    let block = pane_block("4: Recovery Ceremony", app.active_pane() == Pane::Recovery);
    let mut lines: Vec<Line<'_>> = Vec::new();

    if let Some(unlock) = app.recovery_unlock() {
        lines.push(Line::from(Span::styled(
            format!(
                "Unlocked: {} (r{})",
                unlock.recovered_identity, unlock.revision
            ),
            Style::default()
                .fg(Color::Green)
                .add_modifier(Modifier::BOLD),
        )));
        lines.push(Line::from(Span::styled(
            unlock.warning.as_str(),
            Style::default().fg(Color::Yellow),
        )));
    }

    if let Some(status) = app.recovery_status_view() {
        let active_gen = status
            .active_generation
            .map_or_else(|| "none".to_owned(), |g| g.to_string());
        let pending_gen = status
            .pending_generation
            .map_or_else(|| "none".to_owned(), |g| g.to_string());
        lines.push(Line::from(format!(
            "Active Gen: {active_gen} | Pending Gen: {pending_gen} | Confirmed: {}/{} | Drilled: {} | CanActivate: {}",
            status.confirmed_share_ids.len(),
            status.required_confirmations,
            status.drilled,
            status.can_activate
        )));
        lines.push(Line::from(format!(
            "Admin: {} | Held shares: {}",
            status.can_administer,
            app.issued_share_count()
        )));
        for warning in &status.distribution_warnings {
            lines.push(Line::from(Span::styled(
                warning.as_str(),
                Style::default().fg(Color::Yellow),
            )));
        }
    } else {
        lines.push(Line::from("Loading recovery status..."));
    }

    lines.push(Line::from(
        "Keys: i:issue  m:confirm  d:drill  a:activate  k:cancel  v:recover(3-of-5)",
    ));

    let widget = Paragraph::new(lines).block(block).wrap(Wrap { trim: true });
    frame.render_widget(widget, area);
}

fn modal_area(area: Rect) -> Rect {
    let x = area.x.saturating_add(2);
    let y = area.y.saturating_add(2);
    let width = area.width.saturating_sub(4).max(1);
    let height = area.height.saturating_sub(4).max(1);
    Rect::new(x, y, width, height)
}

fn render_publish_modal(frame: &mut Frame<'_>, modal: &PublishModalState) {
    let area = modal_area(frame.area());
    frame.render_widget(Clear, area);
    let preview = modal.preview();
    let block = Block::default()
        .title("Publish Preview (p)")
        .borders(Borders::ALL)
        .border_style(
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        );

    let recipients = match &preview.recipients {
        Some(list) => list.join(", "),
        None => "Anonymous (public)".to_owned(),
    };
    let mut lines = vec![
        Line::from(format!(
            "Vault: {} | Zone: {}",
            preview.vault_id, preview.zone
        )),
        Line::from(format!("Audience: {}", preview.audience_label)),
        Line::from(format!(
            "Loc: {}",
            format_storage_location(&preview.storage_location)
        )),
        Line::from(format!("Recipients: {recipients}")),
    ];
    for warning in &preview.warnings {
        let style = if preview.is_public_plaintext {
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(Color::Yellow)
        };
        lines.push(Line::from(Span::styled(format!("Warn: {warning}"), style)));
    }
    lines.push(Line::from("---"));
    lines.push(Line::from(format!("Draft: {}", modal.draft())));
    let hint = if modal.is_editing() {
        "[typing...  Enter/Tab:review preview  Esc:cancel]"
    } else {
        "[e:edit draft  y/Enter:publish  Esc:cancel]"
    };
    lines.push(Line::from(Span::styled(
        hint,
        Style::default().fg(Color::DarkGray),
    )));

    let widget = Paragraph::new(lines).block(block).wrap(Wrap { trim: true });
    frame.render_widget(widget, area);
}

fn render_revoke_modal(frame: &mut Frame<'_>, modal: &RevokeModalState) {
    let area = modal_area(frame.area());
    frame.render_widget(Clear, area);
    let preview = modal.preview();
    let block = Block::default()
        .title("Revoke Access (x)")
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::Red).add_modifier(Modifier::BOLD));

    let scope_label = match modal.scope() {
        RevocationScope::Account => "Account",
        RevocationScope::CastleOnly => "CastleOnly",
    };
    let mut lines = vec![
        Line::from(format!(
            "Target: {} | Scope: {scope_label}",
            modal.target_account()
        )),
        Line::from(Span::styled(
            preview.headline.as_str(),
            Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
        )),
        Line::from(format!(
            "Affected zones: {}",
            preview.affected_zones.join(", ")
        )),
    ];
    for consequence in &preview.consequences {
        lines.push(Line::from(format!("- {consequence}")));
    }
    lines.push(Line::from(Span::styled(
        "[s:toggle scope  y/Enter:revoke  Esc:cancel]",
        Style::default().fg(Color::DarkGray),
    )));

    let widget = Paragraph::new(lines).block(block).wrap(Wrap { trim: true });
    frame.render_widget(widget, area);
}

fn render_footer(frame: &mut Frame<'_>, area: Rect) {
    let text = "Tab/1-4/g:pane  Up/Dn:sel  L/R:zone  p:pub  x:rev  c:clr  r:ref  Esc  q:quit";
    let footer = Paragraph::new(text)
        .style(Style::default().fg(Color::DarkGray))
        .wrap(Wrap { trim: true });
    frame.render_widget(footer, area);
}

const fn level_label(level: ZoneAccessLevel) -> &'static str {
    match level {
        ZoneAccessLevel::Public => "public",
        ZoneAccessLevel::Admitted => "admitted",
        ZoneAccessLevel::Member => "member",
        ZoneAccessLevel::Principal => "principal",
        ZoneAccessLevel::Denied { reason } => denial_short_label(reason),
    }
}

const fn denial_short_label(reason: DenialReason) -> &'static str {
    match reason {
        DenialReason::UnverifiedAccount => "unverif",
        DenialReason::MissingCastleKey => "no-cas",
        DenialReason::TownAdmissionRevoked => "revoked",
        DenialReason::AuthorityUnreachable => "offline",
        DenialReason::RevocationFenceActive => "fenced",
        DenialReason::InsufficientRecoveryShares => "no-quor",
        DenialReason::WrongAccountForDevice => "bad-dev",
        DenialReason::AlphaVaultUnsupported => "alpha",
        DenialReason::ItemUnavailableOrDenied => "denied",
    }
}

const fn short_zone_name(zone: Zone) -> &'static str {
    match zone {
        Zone::PublicTown => "PubTown",
        Zone::RestrictedTown => "ResTown",
        Zone::Castle => "Castle",
        Zone::Keep => "Keep",
    }
}

fn format_storage_location(loc: &StorageLocationView) -> String {
    match loc {
        StorageLocationView::LocalReplica { path } => format!("local:{path}"),
        StorageLocationView::PublicPds { origin } => format!("pds:{origin}"),
        StorageLocationView::SpacePds { origin, space_ref } => {
            format!("space:{origin} {space_ref}")
        }
        StorageLocationView::S3Replica { bucket } => format!("s3:{bucket}"),
        StorageLocationView::AuthorityProxied { origin } => format!("proxy:{origin}"),
    }
}

fn shorten_id(id: &str) -> String {
    if id.len() <= 16 || !id.is_char_boundary(8) || !id.is_char_boundary(id.len() - 4) {
        id.to_owned()
    } else {
        format!("{}..{}", &id[..8], &id[id.len() - 4..])
    }
}
