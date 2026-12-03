//! Ratatui rendering for [`TuiApp`], targeting `80x24` and larger terminals.

use keytog_app::{StorageLocationView, ZoneAccessLevel};
use keytog_core::beta_access::Zone;
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Cell, Paragraph, Row, Table, Wrap};

use crate::app::{Pane, TuiApp, ZONES};

/// Renders the full [`TuiApp`] interface into `frame`.
pub fn render(frame: &mut Frame<'_>, app: &TuiApp) {
    let root = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(4),
            Constraint::Length(7),
            Constraint::Min(10),
            Constraint::Length(2),
        ])
        .split(frame.area());

    render_header(frame, root[0], app);
    render_matrix(frame, root[1], app);

    let bottom = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
        .split(root[2]);
    render_zone(frame, bottom[0], app);
    render_item(frame, bottom[1], app);

    render_footer(frame, root[3]);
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

    let table = Table::new(
        rows,
        [
            Constraint::Min(31),
            Constraint::Length(7),
            Constraint::Length(9),
            Constraint::Length(7),
            Constraint::Length(10),
            Constraint::Length(4),
        ],
    )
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
        lines.push(Line::from(open.plaintext().to_owned()));
    } else {
        lines.push(Line::from("No item open."));
        if let Some(reason) = app.denial_banner() {
            lines.push(Line::from(Span::styled(
                reason.explanation(),
                Style::default().fg(Color::Red),
            )));
        }
    }

    let widget = Paragraph::new(lines).block(block).wrap(Wrap { trim: true });
    frame.render_widget(widget, area);
}

fn render_footer(frame: &mut Frame<'_>, area: Rect) {
    let text = "Tab/1-3:pane  Up/Down:select  Left/Right:zone  Enter:open/switch  c:clear  r:refresh  Esc:close  q:quit";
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
        ZoneAccessLevel::Denied { .. } => "denied",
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
