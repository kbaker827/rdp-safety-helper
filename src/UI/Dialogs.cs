using System.Collections.Generic;
using System.Drawing;
using System.Linq;
using System.Windows.Forms;

namespace RdpSafetyHelper.UI
{
    internal abstract class DialogBase : Form
    {
        protected DialogBase(string title, int width, int height)
        {
            AutoScaleDimensions = new SizeF(96, 96);
            AutoScaleMode = AutoScaleMode.Dpi;
            Text = title;
            Font = Theme.Body;
            BackColor = Theme.Paper;
            ForeColor = Theme.Ink;
            ClientSize = new Size(width, height);
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = MinimizeBox = ShowInTaskbar = false;
            StartPosition = FormStartPosition.CenterParent;
        }

        protected static FlowLayoutPanel MakeRow(params Control[] controls)
        {
            var row = new FlowLayoutPanel { AutoSize = true, Dock = DockStyle.Fill, Margin = new Padding(0, 8, 0, 0) };
            row.Controls.AddRange(controls);
            return row;
        }

        protected static Label MakeParagraph(string text, Color color, int width)
        {
            var label = Theme.MakeLabel(text, Theme.Body, color, 8);
            label.MaximumSize = new Size(width, 0);
            return label;
        }
    }

    internal sealed record Destination(string Key, string Address, IReadOnlyList<string> Concerns, string KeptText)
    {
        public override string ToString() => Concerns.Count > 0 ? Address + "  (needs a closer look)" : Address;
    }

    /// <summary>Asks which addresses the user recognizes. Only those files are signed.</summary>
    internal sealed class ConfirmAddressesDialog : DialogBase
    {
        private readonly CheckedListBox _list = new()
        {
            Dock = DockStyle.Fill, CheckOnClick = true, IntegralHeight = false, HorizontalScrollbar = true,
            BorderStyle = BorderStyle.FixedSingle, AccessibleName = "Computers to sign for",
        };

        public ISet<string> Confirmed => new HashSet<string>(_list.CheckedItems.Cast<Destination>().Select(d => d.Key));

        public ConfirmAddressesDialog(IEnumerable<Destination> destinations, string publisher) : base("Confirm the computers", 600, 500)
        {
            var concerns = new TextBox
            {
                Dock = DockStyle.Fill, Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Vertical, BackColor = Color.White,
                ForeColor = Theme.DangerText, BorderStyle = BorderStyle.FixedSingle, AccessibleName = "What to check",
                Margin = new Padding(0, 8, 0, 0),
            };
            _list.SelectedIndexChanged += (_, _) => concerns.Text = _list.SelectedItem is Destination d ? Describe(d) : "";
            _list.Items.AddRange(destinations.Cast<object>().ToArray());
            var proceed = Theme.MakeButton("&Continue", isPrimary: true);
            proceed.DialogResult = DialogResult.OK;
            var cancel = Theme.MakeButton("Cancel");
            cancel.DialogResult = DialogResult.Cancel;
            var all = Theme.MakeButton("Tick &all with nothing unusual");
            all.Click += (_, _) => TickAll();

            var stack = Theme.MakeStack(20);
            stack.RowStyles.Add(new RowStyle());
            stack.RowStyles.Add(new RowStyle());
            stack.RowStyles.Add(new RowStyle(SizeType.Percent, 58));
            stack.RowStyles.Add(new RowStyle(SizeType.Percent, 42));
            stack.RowStyles.Add(new RowStyle());
            stack.Controls.Add(Theme.MakeLabel("Do you recognize these computers?", Theme.Heading, Theme.Ink, 6));
            stack.Controls.Add(MakeParagraph(
                $"Tick each one you recognize. Those files will be signed as \"{publisher}\". The rest will be cleaned but not signed.",
                Theme.Ink, 560));
            stack.Controls.Add(_list);
            stack.Controls.Add(concerns);
            stack.Controls.Add(MakeRow(proceed, cancel, all));
            Controls.Add(stack);
            CancelButton = cancel;
            if (_list.Items.Count > 0)
                _list.SelectedIndex = 0;
        }

        private static string Describe(Destination destination) =>
            "Still shared in the copy: " + (destination.KeptText.Length > 0 ? destination.KeptText : "nothing") + ".\r\n"
            + (destination.Concerns.Count > 0
                ? "Check before signing:\r\n- " + string.Join("\r\n- ", destination.Concerns)
                : "No unusual settings were found.");

        private void TickAll()
        {
            for (var i = 0; i < _list.Items.Count; i++)
                _list.SetItemChecked(i, !(((Destination)_list.Items[i]).Concerns.Count > 0) || _list.GetItemChecked(i));
        }
    }

    internal sealed class NameDialog : DialogBase
    {
        private readonly TextBox _name = new() { Dock = DockStyle.Fill, MaxLength = 64, AccessibleName = "Publisher name" };

        public string PublisherName => _name.Text.Trim();

        public NameDialog() : base("Create a signing certificate", 480, 230)
        {
            var create = Theme.MakeButton("&Create", isPrimary: true);
            create.DialogResult = DialogResult.OK;
            create.Enabled = false;
            var cancel = Theme.MakeButton("Cancel");
            cancel.DialogResult = DialogResult.Cancel;
            _name.TextChanged += (_, _) => create.Enabled = PublisherName.Length > 0;

            var stack = Theme.MakeStack(20);
            stack.Controls.Add(Theme.MakeLabel("Your organization's name", Theme.Heading, Theme.Ink, 6));
            stack.Controls.Add(MakeParagraph(
                "This is the name people will see. The certificate lasts three years, and its private key stays on this PC. "
                + "Other PCs can't confirm the name until they trust the certificate.", Theme.Muted, 440));
            stack.Controls.Add(_name);
            stack.Controls.Add(MakeRow(create, cancel));
            Controls.Add(stack);
            AcceptButton = create;
            CancelButton = cancel;
            ActiveControl = _name;
        }
    }
}
