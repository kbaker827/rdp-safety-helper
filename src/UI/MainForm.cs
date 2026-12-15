using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Threading.Tasks;
using System.Windows.Forms;
using RdpSafetyHelper.Core;

namespace RdpSafetyHelper.UI
{
    internal sealed class MainForm : Form
    {
        private const string DontSign = "Don't sign (clean only)";
        private const int ResultColumn = 3;
        private static readonly double[] ColumnShares = { 0.24, 0.28, 0.22, 0.26 };

        private readonly ListView _files = new()
        {
            View = View.Details, FullRowSelect = true, MultiSelect = false, HideSelection = false, Dock = DockStyle.Fill,
            Font = Theme.Body, BorderStyle = BorderStyle.None, ShowItemToolTips = true, AccessibleName = "RDP files",
        };
        private readonly DetailsPanel _details = new();
        private readonly ComboBox _certificates = new()
        {
            DropDownStyle = ComboBoxStyle.DropDownList, Width = 390, Anchor = AnchorStyles.Left,
            Margin = new Padding(0, 0, 8, 0), AccessibleName = "Signing certificate",
        };
        private readonly Button _add = Theme.MakeButton("&Add files...");
        private readonly Button _addFolder = Theme.MakeButton("Add &folder...");
        private readonly Button _help;
        private readonly Button _setup = Theme.MakeButton("&Certificate setup...");
        private readonly Button _open = Theme.MakeButton("&Open copies folder");
        private readonly Button _run = Theme.MakeButton("&Make safer copies", isPrimary: true);
        private readonly Label _status = Theme.MakeLabel("Drop RDP files or folders anywhere in this window.", Theme.Body, Theme.Muted, 0);
        private IReadOnlyList<FileEntry> _entries = new FileEntry[0];
        private string? _lastFolder;
        private bool _isCopying;

        public MainForm(string[] startPaths)
        {
            AutoScaleDimensions = new SizeF(96, 96);
            AutoScaleMode = AutoScaleMode.Dpi;
            Text = "RDP Safety Helper";
            Icon = Theme.LoadIcon(SystemInformation.IconSize.Width);
            Font = Theme.Body;
            BackColor = Theme.Paper;
            ForeColor = Theme.Ink;
            ClientSize = new Size(1080, 680);
            MinimumSize = new Size(940, 580);
            StartPosition = FormStartPosition.CenterScreen;
            AllowDrop = true;
            _help = HelpMenu.MakeButton(CheckForUpdates);
            BuildLayout();
            WireEvents();
            LoadCertificates(null, pickRecommended: true);
            SetBusy(false);
            Shown += async (_, _) => { FitColumns(); if (startPaths.Length > 0) await AddPaths(startPaths); };
        }

        private int SelectedIndex => _files.SelectedIndices.Count > 0 ? _files.SelectedIndices[0] : -1;

        private FileEntry? Current => SelectedIndex >= 0 ? _entries[SelectedIndex] : null;

        private void BuildLayout()
        {
            var header = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, BackColor = Theme.Ink, Padding = new Padding(20, 14, 20, 14) };
            var title = Theme.MakeLabel("RDP Safety Helper", Theme.Title, Color.White, 0);
            title.Margin = new Padding(0, 0, 28, 0);
            var logo = new PictureBox
            {
                Image = Theme.LoadIcon(64).ToBitmap(), SizeMode = PictureBoxSizeMode.Zoom, Size = new Size(38, 38),
                Margin = new Padding(0, 0, 10, 0), TabStop = false,
            };
            header.Controls.AddRange(new Control[] { logo, title, _add, _addFolder, _help });

            var split = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 2, Padding = new Padding(20, 16, 20, 0) };
            split.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 56));
            split.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 44));
            split.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
            _files.Margin = new Padding(0, 0, 14, 0);
            _details.Margin = new Padding(0);
            split.Controls.Add(_files);
            split.Controls.Add(_details);
            foreach (var column in new[] { "File", "Connects to", "Publisher", "Result" })
                _files.Columns.Add(column);

            Controls.Add(split);
            Controls.Add(BuildFooter());
            Controls.Add(header);
        }

        private Control BuildFooter()
        {
            const int columns = 5, stretchColumn = 3;
            var footer = new TableLayoutPanel { Dock = DockStyle.Bottom, AutoSize = true, ColumnCount = columns, Padding = new Padding(20, 12, 20, 14) };
            for (var i = 0; i < columns; i++)
                footer.ColumnStyles.Add(i == stretchColumn ? new ColumnStyle(SizeType.Percent, 100) : new ColumnStyle());
            var signAs = Theme.MakeLabel("Sign as", Theme.Strong, Theme.Ink, 0);
            signAs.Anchor = AnchorStyles.Left;
            signAs.Margin = new Padding(0, 0, 8, 0);
            _open.Anchor = AnchorStyles.Right;
            _run.Margin = new Padding(0);
            _status.Margin = new Padding(0, 10, 0, 0);
            var row = new Control[] { signAs, _certificates, _setup, _open, _run };
            for (var i = 0; i < columns; i++)
                footer.Controls.Add(row[i], i, 0);
            footer.Controls.Add(_status, 0, 1);
            footer.SetColumnSpan(_status, columns);
            return footer;
        }

        private void WireEvents()
        {
            _add.Click += async (_, _) => await PickFiles();
            _addFolder.Click += async (_, _) => await PickFolder();
            _setup.Click += (_, _) => ShowSetup();
            _open.Click += (_, _) => Process.Start("explorer.exe", $"\"{_lastFolder}\"");
            _run.Click += async (_, _) => await MakeCopies();
            _files.SelectedIndexChanged += (_, _) => _details.ShowEntry(Current);
            _files.Resize += (_, _) => FitColumns();
            _details.KeepChanged += SaveKeepChoice;
            FormClosing += (_, e) =>
            {
                // Closing now could leave a half-made copy behind.
                if (!_isCopying || e.CloseReason != CloseReason.UserClosing)
                    return;
                e.Cancel = true;
                _status.Text = "Still working. Close the window when this finishes.";
            };
            DragEnter += (_, e) => e.Effect = !UseWaitCursor && e.Data.GetDataPresent(DataFormats.FileDrop) ? DragDropEffects.Copy : DragDropEffects.None;
            DragDrop += async (_, e) => await AddPaths((string[])e.Data.GetData(DataFormats.FileDrop));
        }

        private void LoadCertificates(SigningCertificate? preferred, bool pickRecommended)
        {
            IReadOnlyList<SigningCertificate> found;
            try
            {
                found = Certificates.FindForSigning();
            }
            catch (CryptographicException ex)
            {
                found = new SigningCertificate[0];
                _status.Text = "Your certificates could not be read: " + ex.Message;
            }
            _certificates.Items.Clear();
            _certificates.Items.Add(DontSign);
            _certificates.Items.AddRange(found.Cast<object>().ToArray());
            // Only a trusted code-signing certificate is picked without the user choosing it.
            var choice = found.FirstOrDefault(c => c.Certificate.Thumbprint == preferred?.Certificate.Thumbprint)
                ?? (pickRecommended ? found.FirstOrDefault(c => c.IsRecommended) : null);
            _certificates.SelectedIndex = choice is null ? 0 : _certificates.Items.IndexOf(choice);
        }

        private void ShowSetup()
        {
            using var dialog = new SetupDialog(_certificates.SelectedItem as SigningCertificate);
            dialog.ShowDialog(this);
            LoadCertificates(dialog.Selected, pickRecommended: false);
        }

        private Task CheckForUpdates()
        {
            var before = _status.Text;
            return RunBusy("Checking for updates...", async () =>
            {
                try
                {
                    var newest = await UpdateCheck.GetNewestAsync();
                    UseWaitCursor = false;
                    HelpMenu.ShowResult(this, newest);
                }
                catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or InvalidDataException)
                {
                    UseWaitCursor = false;
                    HelpMenu.ShowProblem(this, ex);
                }
                return before;
            });
        }

        private async Task PickFiles()
        {
            using var dialog = new OpenFileDialog { Filter = "Remote Desktop files (*.rdp)|*.rdp", Multiselect = true };
            if (dialog.ShowDialog(this) == DialogResult.OK)
                await AddPaths(dialog.FileNames);
        }

        private async Task PickFolder()
        {
            using var dialog = new FolderBrowserDialog { Description = "Choose a folder. Folders inside it are searched too.", ShowNewFolderButton = false };
            if (dialog.ShowDialog(this) == DialogResult.OK)
                await AddPaths(new[] { dialog.SelectedPath });
        }

        private Task AddPaths(string[] paths) => RunBusy("Checking files...", async () =>
        {
            var known = new HashSet<string>(_entries.Select(e => e.FullPath), StringComparer.OrdinalIgnoreCase);
            var (search, added) = await Task.Run(() =>
            {
                var result = FileSearch.Find(paths);
                return (result, result.Files.Where(f => !known.Contains(f)).Select(FileEntry.Load).ToList());
            });
            var selected = added.Count > 0 ? _entries.Count : SelectedIndex;
            _entries = _entries.Concat(added).ToList();
            RefreshList(selected);
            return (added.Count == 0 ? "No new RDP files were found." : $"Files checked: {added.Count}. Nothing has been changed.")
                + (search.SkippedFolders > 0 ? $" Folders that could not be opened: {search.SkippedFolders}." : "");
        });

        private async Task MakeCopies()
        {
            var signer = _certificates.SelectedItem as SigningCertificate;
            ISet<string> confirmed = new HashSet<string>();
            var destinations = _entries.Where(e => e.Report?.CanSign == true)
                .GroupBy(e => e.ConfirmationKey)
                .Select(g => new Destination(g.Key, g.First().Report!.DestinationText, g.First().Report!.SigningConcerns, g.First().KeptText)).ToList();
            if (signer is not null && destinations.Count > 0)
            {
                using var dialog = new ConfirmAddressesDialog(destinations, signer.Name);
                if (dialog.ShowDialog(this) != DialogResult.OK)
                    return;
                confirmed = dialog.Confirmed;
            }
            _isCopying = true;
            await RunBusy("Making copies...", async () =>
            {
                var selected = SelectedIndex;
                var entries = _entries;
                var results = await Task.Run(() => entries.Select(e => CopyOne(e, signer?.Certificate, confirmed)).ToList());
                var copies = results.Select(r => r.Copy).OfType<SafeCopy>().ToList();
                _entries = results.Select(r => r.Entry).ToList();
                _lastFolder = copies.Count > 0 ? Path.GetDirectoryName(copies[copies.Count - 1].FullPath) : _lastFolder;
                RefreshList(selected);
                var failed = results.Count - copies.Count;
                return $"Copies made: {copies.Count}, signed: {copies.Count(c => c.IsSigned)}. They are in \"{SafeCopyWriter.FolderName}\" next to each original."
                    + (failed > 0 ? $" Failed: {failed}. See the Result column." : "");
            });
            _isCopying = false;
        }

        private static (FileEntry Entry, SafeCopy? Copy) CopyOne(FileEntry entry, X509Certificate2? certificate, ISet<string> confirmed)
        {
            if (entry.Content is not { } content || entry.Report is not { } report)
                return (entry with { Result = "Not readable" }, null);
            try
            {
                var sign = report.CanSign && confirmed.Contains(entry.ConfirmationKey);
                var copy = SafeCopyWriter.Create(entry.FullPath, content, new HashSet<string>(entry.KeepIds), sign ? certificate : null);
                return (entry with { Result = copy.IsSigned ? "Copied and signed" : "Copied, not signed" }, copy);
            }
            catch (Exception ex)
            {
                return (entry with { Result = "Failed: " + ex.Message }, null);
            }
        }

        private void SaveKeepChoice(IReadOnlyList<string> keepIds)
        {
            if (Current is not { } current)
                return;
            var updated = current with { KeepIds = keepIds, Result = "" };
            _entries = _entries.Select(e => ReferenceEquals(e, current) ? updated : e).ToList();
            _files.Items[SelectedIndex].SubItems[ResultColumn].Text = updated.Status;
        }

        private async Task RunBusy(string message, Func<Task<string>> work)
        {
            _status.Text = message;
            SetBusy(true);
            try
            {
                _status.Text = await work();
            }
            catch (Exception ex)
            {
                _status.Text = "That didn't work: " + ex.Message;
            }
            finally
            {
                SetBusy(false);
            }
        }

        private void SetBusy(bool isBusy)
        {
            UseWaitCursor = isBusy;
            foreach (var control in new Control[] { _add, _addFolder, _help, _setup, _certificates, _details, _files })
                control.Enabled = !isBusy;
            _run.Enabled = !isBusy && _entries.Any(e => e.IsReady);
            _open.Enabled = !isBusy && _lastFolder is not null;
        }

        private void RefreshList(int selectedIndex)
        {
            _files.BeginUpdate();
            _files.Items.Clear();
            _files.Items.AddRange(_entries.Select(MakeItem).ToArray());
            _files.EndUpdate();
            FitColumns();
            if (_files.Items.Count > 0)
            {
                var index = Math.Min(Math.Max(selectedIndex, 0), _files.Items.Count - 1);
                _files.Items[index].Selected = true;
                _files.EnsureVisible(index);
            }
            _details.ShowEntry(Current);
        }

        private static ListViewItem MakeItem(FileEntry entry) =>
            new(new[]
            {
                TextSafety.Clean(Path.GetFileName(entry.FullPath)), entry.Report?.DestinationText ?? "", entry.Report?.Signature.Publisher ?? "", entry.Status,
            })
            {
                ToolTipText = TextSafety.Full(entry.FullPath) + "\n" + TextSafety.Clean(entry.Report?.DestinationText ?? entry.Problem ?? "") + "\n" + entry.Status,
                ForeColor = Theme.For(entry.Report?.Worst ?? Severity.Danger),
            };

        private void FitColumns()
        {
            for (var i = 0; i < _files.Columns.Count; i++)
                _files.Columns[i].Width = (int)((_files.ClientSize.Width - 2) * ColumnShares[i]);
        }
    }
}
