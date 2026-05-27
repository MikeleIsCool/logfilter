"""
ui/helpers.py — shared widget-building helpers used by multiple tabs.
"""
from __future__ import annotations

from PyQt6.QtWidgets import QButtonGroup, QHBoxLayout, QRadioButton, QWidget


def build_device_row(
    parent: QWidget,
    labels: tuple[str, ...] = ("Cisco", "MikroTik", "Auto"),
    default_index: int = -1,
) -> tuple[QHBoxLayout, list[QRadioButton], QButtonGroup]:
    """Builds a horizontal row of exclusive radio buttons.

    Args:
        parent:        The widget that owns the QButtonGroup.
        labels:        Text for each radio button.
        default_index: Which button is checked initially (-1 = last).

    Returns:
        (row_layout, [radio_buttons], button_group)

    Usage example::

        row, (rb_cisco, rb_mikrotik, rb_auto), _ = build_device_row(self)
        row.insertWidget(0, my_label)   # prepend a label if needed
        layout.addLayout(row)
    """
    row = QHBoxLayout()
    row.setSpacing(10)

    group = QButtonGroup(parent)
    buttons: list[QRadioButton] = []

    for text in labels:
        rb = QRadioButton(text)
        group.addButton(rb)
        row.addWidget(rb)
        buttons.append(rb)

    row.addStretch()
    buttons[default_index].setChecked(True)
    return row, buttons, group
