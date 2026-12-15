using System;
using System.Collections.Generic;
using System.Drawing;
using System.Linq;
using System.Windows.Forms;
using RdpSafetyHelper.Core;

namespace RdpSafetyHelper.UI
{
    /// <summary>Shows what one file does and lets the user keep individual resources.</summary>
    internal sealed class DetailsPanel : UserControl
    {
        private const string RequestHeader = "File asks for it";
        private const string RiskHint = "Everything is turned off in the copy. Tick only what people need.";
        private readonly Label _address = Theme.MakeLabel("", Theme.Heading, Theme.Ink, 2);
        private readonly Label _publisher = Theme.MakeLabel("", Theme.Body, Theme.Muted, 10);
        private readonly RichTextBox _findings = new()
        {
            ReadOnly = true, BorderStyle = BorderStyle.None, Dock = DockStyle.Fill, BackColor = Color.White,
            Font = Theme.Body, DetectUrls = false, AccessibleName = "Warning signs",
        };
        private readonly ListView _resources = new()
        {
            View = View.Details, CheckBoxes = true, FullRowSelect = true, MultiSelect = false, Dock = DockStyle.Fill,
            HeaderStyle = ColumnHeaderStyle.Nonclickable, BorderStyle = BorderStyle.FixedSingle, Font = Theme.Body,
            AccessibleName = "Resources to keep sharing", HideSelection = false,
        };
        private readonly Label _risk = Theme.MakeLabel(RiskHint, Theme.Body, Theme.Muted);
        private bool _isLoading;

        public event Action<IReadOnlyList<string>>? KeepChanged;

        public DetailsPanel()
        {
            BackColor = Color.White;
            Dock = DockStyle.Fill;
            _resources.Columns.Add("Keep sharing");
            _resources.Columns.Add(RequestHeader);
            _resources.ItemChecked += (_, _) => OnKeepChanged();
            _resources.SelectedIndexChanged += (_, _) => ShowRisk();
            _resources.Resize += (_, _) => FitColumns();
            // Filling the column makes long addresses wrap instead of running off the edge.
            _address.Dock = _publisher.Dock = DockStyle.Fill;
            _risk.AutoSize = false;
            _risk.Dock = DockStyle.Fill;
            _risk.Margin = new Padding(0, 6, 0, 0);

            var stack = Theme.MakeStack(16);
            stack.RowStyles.Add(new RowStyle());
            stack.RowStyles.Add(new RowStyle());
            stack.RowStyles.Add(new RowStyle(SizeType.Percent, 38));
            stack.RowStyles.Add(new RowStyle(SizeType.Percent, 62));
            stack.RowStyles.Add(new RowStyle(SizeType.Absolute, 46));
            foreach (var control in new Control[] { _address, _publisher, _findings, _resources, _risk })
                stack.Controls.Add(control);
            Controls.Add(stack);
            ShowEntry(null);
        }

        public void ShowEntry(FileEntry? entry)
        {
            _isLoading = true;
            _address.Text = entry?.Report?.DestinationText ?? (entry is null ? "No file selected" : "This file can't be read");
            _publisher.Text = entry?.Report is { } report ? "Publisher: " + report.Signature.Publisher
                : entry?.Problem ?? "Add RDP files to see where they connect and what they share.";
            ShowFindings(entry?.Report);
            _resources.Items.Clear();
            if (entry is { Report: { } details, Content: { } content })
                _resources.Items.AddRange(Redirections.All.Select(r => MakeItem(r, content, details, entry.KeepIds)).ToArray());
            _resources.Visible = _risk.Visible = entry?.Report is not null;
            _isLoading = false;
            FitColumns();
            ShowRisk();
        }

        private static ListViewItem MakeItem(Redirection resource, RdpFile content, RdpReport report, IReadOnlyList<string> keepIds)
        {
            var isRequested = report.Requested.Contains(resource);
            return new ListViewItem(new[] { resource.Label, !isRequested ? "No" : resource.IsMissingFrom(content) ? "By default" : "Yes" })
            {
                Tag = resource,
                Checked = keepIds.Contains(resource.Id),
                ForeColor = !isRequested ? Theme.Muted : resource.IsHighRisk ? Theme.DangerText : Theme.CautionText,
            };
        }

        private void ShowFindings(RdpReport? report)
        {
            _findings.Clear();
            foreach (var finding in report?.Findings ?? new Finding[0])
            {
                Append(Theme.Word(finding.Severity) + "  ", Theme.Strong, Theme.For(finding.Severity));
                Append(finding.Text + "\n", Theme.Body, Theme.Ink);
            }
            _findings.Select(0, 0);
            _findings.ScrollToCaret();
        }

        private void Append(string text, Font font, Color color)
        {
            _findings.SelectionFont = font;
            _findings.SelectionColor = color;
            _findings.AppendText(text);
        }

        private void ShowRisk()
        {
            var selected = _resources.SelectedItems.Cast<ListViewItem>().FirstOrDefault()?.Tag as Redirection;
            _risk.Text = selected?.Risk ?? RiskHint;
        }

        private void OnKeepChanged()
        {
            if (!_isLoading)
                KeepChanged?.Invoke(_resources.CheckedItems.Cast<ListViewItem>().Select(i => ((Redirection)i.Tag).Id).ToList());
        }

        private void FitColumns()
        {
            var second = TextRenderer.MeasureText(RequestHeader, Theme.Body).Width + 16;
            _resources.Columns[1].Width = second;
            _resources.Columns[0].Width = Math.Max(120, _resources.Width - second - SystemInformation.VerticalScrollBarWidth - 4);
        }
    }
}
