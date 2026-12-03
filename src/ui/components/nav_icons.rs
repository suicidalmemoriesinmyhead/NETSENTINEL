use crate::core::NavTab;
use egui::{Color32, CornerRadius, Pos2, Rect, Sense, Shape, Stroke, StrokeKind, Ui, Vec2};

const ICON_SIZE: f32 = 23.0;
const ICON_STROKE: f32 = 1.7;

pub fn paint(ui: &mut Ui, tab: NavTab, color: Color32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(ICON_SIZE), Sense::hover());
    let painter = ui.painter();
    let center = rect.center();
    let stroke = Stroke::new(ICON_STROKE, color);

    match tab {
        NavTab::Dashboard => {
            for (dx, dy) in [(-4.5, -4.5), (4.5, -4.5), (-4.5, 4.5), (4.5, 4.5)] {
                painter.rect_stroke(
                    centered_rect(center + Vec2::new(dx, dy), Vec2::splat(7.5)),
                    CornerRadius::same(2),
                    stroke,
                    StrokeKind::Inside,
                );
            }
        }
        NavTab::NetworkDiscovery => {
            painter.circle_stroke(center + Vec2::new(-2.0, -2.0), 6.4, stroke);
            painter.line_segment(
                [center + Vec2::new(2.7, 2.7), center + Vec2::new(8.1, 8.1)],
                stroke,
            );
        }
        NavTab::Devices => {
            painter.rect_stroke(
                centered_rect(center + Vec2::new(0.0, -2.5), Vec2::new(18.0, 12.5)),
                CornerRadius::same(2),
                stroke,
                StrokeKind::Inside,
            );
            painter.line_segment(
                [center + Vec2::new(0.0, 3.8), center + Vec2::new(0.0, 7.2)],
                stroke,
            );
            painter.line_segment(
                [center + Vec2::new(-4.7, 7.4), center + Vec2::new(4.7, 7.4)],
                stroke,
            );
        }
        NavTab::PortScanner => {
            painter.rect_stroke(
                centered_rect(center + Vec2::new(0.0, 1.0), Vec2::new(19.0, 12.0)),
                CornerRadius::same(2),
                stroke,
                StrokeKind::Inside,
            );
            for x in [-5.0, 0.0, 5.0] {
                painter.line_segment(
                    [center + Vec2::new(x, 2.0), center + Vec2::new(x, 6.0)],
                    stroke,
                );
            }
            painter.line_segment(
                [
                    center + Vec2::new(-6.5, -5.0),
                    center + Vec2::new(6.5, -5.0),
                ],
                stroke,
            );
        }
        NavTab::RouterAudit => {
            painter.rect_stroke(
                centered_rect(center + Vec2::new(0.0, 5.5), Vec2::new(19.0, 7.0)),
                CornerRadius::same(3),
                stroke,
                StrokeKind::Inside,
            );
            painter.line_segment(
                [
                    center + Vec2::new(-6.8, 2.0),
                    center + Vec2::new(-6.8, -5.5),
                ],
                stroke,
            );
            painter.line_segment(
                [center + Vec2::new(6.8, 2.0), center + Vec2::new(6.8, -5.5)],
                stroke,
            );
            painter.circle_filled(center + Vec2::new(-5.3, 5.6), 0.8, color);
            painter.circle_filled(center + Vec2::new(0.0, 5.6), 0.8, color);
            painter.add(Shape::line(
                arc_points(center + Vec2::new(0.0, -3.0), 4.0, 0.25, 2.9, 8),
                stroke,
            ));
            painter.add(Shape::line(
                arc_points(center + Vec2::new(0.0, -3.0), 7.0, 0.25, 2.9, 10),
                stroke,
            ));
        }
        NavTab::PcSecurity => {
            painter.add(Shape::closed_line(
                vec![
                    center + Vec2::new(0.0, -9.0),
                    center + Vec2::new(7.0, -6.0),
                    center + Vec2::new(6.0, 1.0),
                    center + Vec2::new(3.0, 6.0),
                    center + Vec2::new(0.0, 9.0),
                    center + Vec2::new(-3.0, 6.0),
                    center + Vec2::new(-6.0, 1.0),
                    center + Vec2::new(-7.0, -6.0),
                ],
                stroke,
            ));
        }
        NavTab::Vulnerabilities => {
            painter.circle_stroke(center, 5.0, stroke);
            painter.circle_stroke(center + Vec2::new(0.0, -6.7), 2.1, stroke);
            for side in [-1.0, 1.0] {
                for y in [-4.0, 0.0, 4.0] {
                    painter.line_segment(
                        [
                            center + Vec2::new(side * 4.0, y),
                            center + Vec2::new(side * 8.0, y - 2.0),
                        ],
                        stroke,
                    );
                }
            }
            painter.line_segment(
                [
                    center + Vec2::new(-2.7, -7.5),
                    center + Vec2::new(-5.0, -9.5),
                ],
                stroke,
            );
            painter.line_segment(
                [center + Vec2::new(2.7, -7.5), center + Vec2::new(5.0, -9.5)],
                stroke,
            );
        }
        NavTab::SecurityMonitor => {
            painter.add(Shape::line(
                arc_points(
                    center + Vec2::new(0.0, 3.5),
                    9.0,
                    0.0,
                    std::f32::consts::PI,
                    14,
                ),
                stroke,
            ));
            for angle in [0.0, 0.52, 1.05, 1.57, 2.09, 2.62, std::f32::consts::PI] {
                let outer = center + Vec2::new(-angle.cos() * 9.0, -angle.sin() * 9.0 + 3.5);
                let inner = center + Vec2::new(-angle.cos() * 7.0, -angle.sin() * 7.0 + 3.5);
                painter.line_segment([outer, inner], stroke);
            }
            painter.line_segment(
                [center + Vec2::new(0.0, 3.5), center + Vec2::new(4.8, -2.5)],
                stroke,
            );
            painter.circle_filled(center + Vec2::new(0.0, 3.5), 1.8, color);
        }
        NavTab::Reports => {
            let file = Rect::from_min_size(center + Vec2::new(-6.5, -9.0), Vec2::new(13.0, 18.0));
            painter.rect_stroke(file, CornerRadius::same(2), stroke, StrokeKind::Inside);
            painter.line_segment(
                [center + Vec2::new(1.0, -9.0), center + Vec2::new(6.5, -3.5)],
                stroke,
            );
            painter.line_segment(
                [center + Vec2::new(1.0, -9.0), center + Vec2::new(1.0, -3.5)],
                stroke,
            );
            painter.line_segment(
                [center + Vec2::new(1.0, -3.5), center + Vec2::new(6.0, -3.5)],
                stroke,
            );
            painter.line_segment(
                [center + Vec2::new(-3.5, 1.0), center + Vec2::new(3.5, 1.0)],
                stroke,
            );
            painter.line_segment(
                [center + Vec2::new(-3.5, 5.0), center + Vec2::new(3.5, 5.0)],
                stroke,
            );
        }
        NavTab::Settings => {
            let points = (0..16)
                .map(|index| {
                    let angle =
                        std::f32::consts::TAU * index as f32 / 16.0 - std::f32::consts::FRAC_PI_2;
                    let radius = if index % 2 == 0 { 9.0 } else { 7.2 };
                    center + Vec2::new(angle.cos() * radius, angle.sin() * radius)
                })
                .collect();
            painter.add(Shape::closed_line(points, stroke));
            painter.circle_stroke(center, 3.3, stroke);
        }
    }
}

fn centered_rect(center: Pos2, size: Vec2) -> Rect {
    Rect::from_center_size(center, size)
}

fn arc_points(center: Pos2, radius: f32, from: f32, to: f32, segments: usize) -> Vec<Pos2> {
    (0..=segments)
        .map(|step| {
            let angle = from + (to - from) * step as f32 / segments as f32;
            center + Vec2::new(angle.cos() * radius, -angle.sin() * radius)
        })
        .collect()
}
