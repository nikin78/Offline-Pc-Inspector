using System.Runtime.InteropServices;
using OfflinePcInspector.Core;

namespace OfflinePcInspector.UI;

internal sealed class MainForm : Form
{
    private readonly IDriveCatalog _driveCatalog;
    private readonly IInspectionService _inspectionService;
    private readonly IInventoryCsv _inventoryCsv;

    private CancellationTokenSource? _inspectCts;
    private Task<InspectionReport>? _runningInspection;
    private Task? _runningCsvSave;
    private InspectionReport? _currentReport;
    private bool _isBusy;
    private bool _waitingToClose;
    private bool _canCloseNow;

    // Top bar controls
    private readonly ComboBox _driveCombo;
    private readonly Button _refreshButton;
    private readonly Button _inspectButton;
    private readonly Button _cancelButton;
    private readonly ProgressBar _progressBar;

    // Warning banner
    private readonly Panel _warningBanner;
    private readonly Label _warningLabel;

    // Hero AssetNo card
    private readonly Label _assetValueLabel;
    private readonly Label _assetSourceBadge;
    private int? _offlineDiskCount;
    private readonly Button _copyAssetButton;
    private readonly Button _copySummaryButton;
    private readonly Button _saveCsvButton;

    // Secondary info labels
    private readonly Label _netBiosValue;
    private readonly Label _hostNameValue;
    private readonly Label _domainWorkgroupValue;
    private readonly Label _targetControlSetValue;
    private readonly Label _auxiliaryIdsValue;

    // Network grid & filter
    private readonly CheckBox _hideNoIpCheckBox;
    private readonly Label _adapterCountLabel;
    private readonly DataGridView _adapterGrid;

    // Bottom status bar
    private readonly Label _releaseStatusLabel;
    private readonly Label _actionStatusLabel;

    internal MainForm(IDriveCatalog driveCatalog, IInspectionService inspectionService, IInventoryCsv inventoryCsv)
    {
        _driveCatalog = driveCatalog;
        _inspectionService = inspectionService;
        _inventoryCsv = inventoryCsv;

        Text = "Offline PC Inspector — 오프라인 Windows & NetClient6 관리번호 조회";
        StartPosition = FormStartPosition.CenterScreen;
        MinimumSize = new Size(940, 680);
        Size = new Size(1060, 760);
        Font = new Font("Malgun Gothic", 9.5f, FontStyle.Regular);
        BackColor = Color.FromArgb(245, 247, 250);

        // Root layout
        var root = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            ColumnCount = 1,
            RowCount = 6,
            Padding = new Padding(12),
        };
        root.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f));
        root.RowStyles.Add(new RowStyle(SizeType.AutoSize));      // 0: Drive toolbar
        root.RowStyles.Add(new RowStyle(SizeType.AutoSize));      // 1: Warning banner
        root.RowStyles.Add(new RowStyle(SizeType.AutoSize));      // 2: Hero AssetNo card
        root.RowStyles.Add(new RowStyle(SizeType.AutoSize));      // 3: Secondary info grid
        root.RowStyles.Add(new RowStyle(SizeType.Percent, 100f)); // 4: Network adapters
        root.RowStyles.Add(new RowStyle(SizeType.AutoSize));      // 5: Bottom safe-removal & status bar

        // ---- Row 0: Drive selection toolbar ----
        var topPanel = new Panel
        {
            Dock = DockStyle.Top,
            Height = 46,
            BackColor = Color.White,
            Padding = new Padding(10, 8, 10, 8),
            Margin = new Padding(0, 0, 0, 8),
        };
        topPanel.Paint += DrawCardBorder;

        var topFlow = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            ColumnCount = 6,
            RowCount = 1,
        };
        topFlow.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        topFlow.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f));
        topFlow.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        topFlow.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        topFlow.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        topFlow.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));

        var driveLabel = new Label
        {
            Text = "대상 드라이브:",
            AutoSize = true,
            Anchor = AnchorStyles.Left,
            Font = new Font(Font, FontStyle.Bold),
            Margin = new Padding(0, 4, 8, 0),
        };

        _driveCombo = new ComboBox
        {
            Dock = DockStyle.Fill,
            DropDownStyle = ComboBoxStyle.DropDownList,
            Margin = new Padding(0, 2, 8, 0),
        };
        _driveCombo.SelectedIndexChanged += (_, _) => OnSelectedDriveChanged();

        _refreshButton = new Button
        {
            Text = "새로고침",
            AutoSize = true,
            MinimumSize = new Size(86, 28),
            Margin = new Padding(0, 0, 6, 0),
        };
        _refreshButton.Click += async (_, _) => await RefreshDrivesAsync();

        _inspectButton = new Button
        {
            Text = "조회",
            AutoSize = true,
            MinimumSize = new Size(86, 28),
            BackColor = Color.FromArgb(24, 90, 188),
            ForeColor = Color.White,
            FlatStyle = FlatStyle.Flat,
            Font = new Font(Font, FontStyle.Bold),
            Margin = new Padding(0, 0, 6, 0),
        };
        _inspectButton.FlatAppearance.BorderSize = 0;
        _inspectButton.Click += async (_, _) => await InspectSelectedDriveAsync();

        _cancelButton = new Button
        {
            Text = "취소",
            AutoSize = true,
            MinimumSize = new Size(70, 28),
            Enabled = false,
            Margin = new Padding(0, 0, 8, 0),
        };
        _cancelButton.Click += (_, _) => CancelInspection();

        _progressBar = new ProgressBar
        {
            Width = 110,
            Height = 18,
            Style = ProgressBarStyle.Marquee,
            MarqueeAnimationSpeed = 25,
            Visible = false,
            Anchor = AnchorStyles.Left,
            Margin = new Padding(0, 5, 0, 0),
        };

        topFlow.Controls.Add(driveLabel, 0, 0);
        topFlow.Controls.Add(_driveCombo, 1, 0);
        topFlow.Controls.Add(_refreshButton, 2, 0);
        topFlow.Controls.Add(_inspectButton, 3, 0);
        topFlow.Controls.Add(_cancelButton, 4, 0);
        topFlow.Controls.Add(_progressBar, 5, 0);
        topPanel.Controls.Add(topFlow);

        // ---- Row 1: Warning / partial exception banner ----
        _warningBanner = new Panel
        {
            Dock = DockStyle.Top,
            AutoSize = true,
            Visible = false,
            BackColor = Color.FromArgb(255, 244, 229),
            Padding = new Padding(12, 8, 12, 8),
            Margin = new Padding(0, 0, 0, 8),
        };
        _warningBanner.Paint += (_, e) =>
        {
            using var pen = new Pen(Color.FromArgb(230, 162, 60));
            e.Graphics.DrawRectangle(pen, 0, 0, _warningBanner.Width - 1, _warningBanner.Height - 1);
        };
        _warningLabel = new Label
        {
            Dock = DockStyle.Fill,
            AutoSize = true,
            ForeColor = Color.FromArgb(128, 68, 0),
        };
        _warningBanner.Controls.Add(_warningLabel);
        WrapLabelsToPanel(_warningBanner, _warningLabel);

        // ---- Row 2: Hero AssetNo Card ----
        var heroPanel = new Panel
        {
            Dock = DockStyle.Top,
            AutoSize = true,
            BackColor = Color.White,
            Padding = new Padding(16, 12, 16, 12),
            Margin = new Padding(0, 0, 0, 8),
        };
        heroPanel.Paint += DrawCardBorder;

        var heroLayout = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            AutoSize = true,
            ColumnCount = 2,
            RowCount = 2,
        };
        heroLayout.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f));
        heroLayout.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));

        var assetCaption = new Label
        {
            Text = "NetClient6 관리번호 (AssetNo)",
            AutoSize = true,
            ForeColor = Color.FromArgb(90, 102, 120),
            Font = new Font(Font, FontStyle.Bold),
            Margin = new Padding(0, 0, 0, 2),
        };

        var assetValueFlow = new FlowLayoutPanel
        {
            Dock = DockStyle.Fill,
            AutoSize = true,
            FlowDirection = FlowDirection.LeftToRight,
            WrapContents = true,
            Margin = new Padding(0),
        };

        _assetValueLabel = new Label
        {
            Text = "-",
            AutoSize = true,
            Font = new Font("Malgun Gothic", 24f, FontStyle.Bold),
            ForeColor = Color.FromArgb(16, 42, 86),
            Margin = new Padding(0, 0, 14, 0),
        };

        _assetSourceBadge = new Label
        {
            Text = "조회 대기",
            AutoSize = true,
            Padding = new Padding(8, 4, 8, 4),
            BackColor = Color.FromArgb(236, 240, 245),
            ForeColor = Color.FromArgb(72, 84, 100),
            Font = new Font("Malgun Gothic", 9f, FontStyle.Bold),
            Margin = new Padding(0, 12, 0, 0),
        };

        assetValueFlow.Controls.Add(_assetValueLabel);
        assetValueFlow.Controls.Add(_assetSourceBadge);

        var actionFlow = new FlowLayoutPanel
        {
            AutoSize = true,
            FlowDirection = FlowDirection.LeftToRight,
            WrapContents = false,
            Anchor = AnchorStyles.Right | AnchorStyles.Bottom,
            Margin = new Padding(8, 8, 0, 0),
        };

        _copyAssetButton = new Button
        {
            Text = "관리번호 복사",
            AutoSize = true,
            MinimumSize = new Size(106, 32),
            Enabled = false,
            Margin = new Padding(0, 0, 6, 0),
        };
        _copyAssetButton.Click += (_, _) => CopyAssetNo();

        _copySummaryButton = new Button
        {
            Text = "전체 요약 복사",
            AutoSize = true,
            MinimumSize = new Size(112, 32),
            Enabled = false,
            Margin = new Padding(0, 0, 6, 0),
        };
        _copySummaryButton.Click += (_, _) => CopySummary();

        _saveCsvButton = new Button
        {
            Text = "CSV에 누적 저장",
            AutoSize = true,
            MinimumSize = new Size(124, 32),
            BackColor = Color.FromArgb(25, 118, 66),
            ForeColor = Color.White,
            FlatStyle = FlatStyle.Flat,
            Font = new Font(Font, FontStyle.Bold),
            Enabled = false,
        };
        _saveCsvButton.FlatAppearance.BorderSize = 0;
        _saveCsvButton.Click += async (_, _) =>
        {
            if (_waitingToClose || _runningCsvSave != null) return;
            _runningCsvSave = SaveCsvAsync();
            try { await _runningCsvSave; }
            finally { _runningCsvSave = null; }
        };

        actionFlow.Controls.Add(_copyAssetButton);
        actionFlow.Controls.Add(_copySummaryButton);
        actionFlow.Controls.Add(_saveCsvButton);

        heroLayout.Controls.Add(assetCaption, 0, 0);
        heroLayout.Controls.Add(actionFlow, 1, 0);
        heroLayout.Controls.Add(assetValueFlow, 0, 1);
        heroLayout.SetColumnSpan(assetValueFlow, 2);
        heroPanel.Controls.Add(heroLayout);
        WrapLabelsToPanel(heroPanel, _assetValueLabel, _assetSourceBadge);

        // ---- Row 3: Secondary Info Panel ----
        var infoPanel = new Panel
        {
            Dock = DockStyle.Top,
            AutoSize = true,
            BackColor = Color.White,
            Padding = new Padding(14, 10, 14, 10),
            Margin = new Padding(0, 0, 0, 8),
        };
        infoPanel.Paint += DrawCardBorder;

        var infoGrid = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            AutoSize = true,
            ColumnCount = 4,
            RowCount = 4,
        };
        infoGrid.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        infoGrid.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 50f));
        infoGrid.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        infoGrid.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 50f));

        _netBiosValue = CreateInfoValue();
        _hostNameValue = CreateInfoValue();
        _domainWorkgroupValue = CreateInfoValue();
        _targetControlSetValue = CreateInfoValue();
        _auxiliaryIdsValue = CreateInfoValue();
        _auxiliaryIdsValue.ForeColor = Color.FromArgb(95, 105, 120);

        AddInfoPair(infoGrid, 0, 0, "PC 이름 (NetBIOS):", _netBiosValue);
        AddInfoPair(infoGrid, 0, 2, "호스트명 (TCP/IP):", _hostNameValue);
        AddInfoPair(infoGrid, 1, 0, "작업 그룹 / 도메인:", _domainWorkgroupValue);
        infoGrid.SetColumnSpan(_domainWorkgroupValue, 3);
        AddInfoPair(infoGrid, 2, 0, "대상 / ControlSet:", _targetControlSetValue);
        infoGrid.SetColumnSpan(_targetControlSetValue, 3);
        AddInfoPair(infoGrid, 3, 0, "보조 식별자 (EquipCode / EmpNo):", _auxiliaryIdsValue);
        infoGrid.SetColumnSpan(_auxiliaryIdsValue, 3);

        infoPanel.Controls.Add(infoGrid);

        // ---- Row 4: Network Adapters Panel ----
        var netPanel = new Panel
        {
            Dock = DockStyle.Fill,
            BackColor = Color.White,
            Padding = new Padding(12, 10, 12, 10),
            Margin = new Padding(0, 0, 0, 8),
        };
        netPanel.Paint += DrawCardBorder;

        var netLayout = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            ColumnCount = 1,
            RowCount = 2,
        };
        netLayout.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f));
        netLayout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        netLayout.RowStyles.Add(new RowStyle(SizeType.Percent, 100f));

        var netHeader = new TableLayoutPanel
        {
            Dock = DockStyle.Top,
            AutoSize = true,
            ColumnCount = 3,
            RowCount = 1,
            Margin = new Padding(0, 0, 0, 6),
        };
        netHeader.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        netHeader.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f));
        netHeader.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));

        var netTitle = new Label
        {
            Text = "네트워크 어댑터 설정 (고정 IP 상단 강조)",
            AutoSize = true,
            Font = new Font(Font, FontStyle.Bold),
            Anchor = AnchorStyles.Left,
            Margin = new Padding(0, 3, 12, 0),
        };

        _adapterCountLabel = new Label
        {
            Text = string.Empty,
            AutoSize = true,
            ForeColor = Color.FromArgb(95, 105, 120),
            Anchor = AnchorStyles.Left,
            Margin = new Padding(0, 3, 0, 0),
        };

        _hideNoIpCheckBox = new CheckBox
        {
            Text = "IP가 없는 미사용/가상 어댑터 숨기기",
            AutoSize = true,
            Checked = true,
            Anchor = AnchorStyles.Right,
        };
        _hideNoIpCheckBox.CheckedChanged += (_, _) => RefreshAdapterGrid();

        netHeader.Controls.Add(netTitle, 0, 0);
        netHeader.Controls.Add(_adapterCountLabel, 1, 0);
        netHeader.Controls.Add(_hideNoIpCheckBox, 2, 0);

        _adapterGrid = CreateAdapterGrid();

        netLayout.Controls.Add(netHeader, 0, 0);
        netLayout.Controls.Add(_adapterGrid, 0, 1);
        netPanel.Controls.Add(netLayout);

        // ---- Row 5: Bottom Safe Removal & Action Status Bar ----
        var bottomPanel = new Panel
        {
            Dock = DockStyle.Top,
            AutoSize = true,
            BackColor = Color.White,
            Padding = new Padding(10, 6, 10, 6),
        };
        bottomPanel.Paint += DrawCardBorder;

        var bottomLayout = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            AutoSize = true,
            ColumnCount = 1,
            RowCount = 2,
        };
        bottomLayout.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f));

        _releaseStatusLabel = new Label
        {
            Text = "○ 대기 중",
            AutoSize = true,
            Padding = new Padding(8, 2, 8, 2),
            BackColor = Color.FromArgb(236, 240, 245),
            Font = new Font("Malgun Gothic", 9f, FontStyle.Bold),
            ForeColor = Color.FromArgb(72, 84, 100),
            Margin = new Padding(0),
        };

        _actionStatusLabel = new Label
        {
            Text = "드라이브를 스캔하는 중...",
            AutoSize = true,
            ForeColor = Color.FromArgb(72, 84, 100),
            Margin = new Padding(0, 4, 0, 0),
        };

        bottomLayout.Controls.Add(_releaseStatusLabel, 0, 0);
        bottomLayout.Controls.Add(_actionStatusLabel, 0, 1);
        bottomPanel.Controls.Add(bottomLayout);
        WrapLabelsToPanel(bottomPanel, _releaseStatusLabel, _actionStatusLabel);

        // Assemble root
        root.Controls.Add(topPanel, 0, 0);
        root.Controls.Add(_warningBanner, 0, 1);
        root.Controls.Add(heroPanel, 0, 2);
        root.Controls.Add(infoPanel, 0, 3);
        root.Controls.Add(netPanel, 0, 4);
        root.Controls.Add(bottomPanel, 0, 5);
        Controls.Add(root);

        Shown += async (_, _) => await RefreshDrivesAsync();
        FormClosing += OnFormClosingAsync;
    }

    private static void DrawCardBorder(object? sender, PaintEventArgs e)
    {
        if (sender is not Control c) return;
        using var pen = new Pen(Color.FromArgb(218, 224, 232));
        e.Graphics.DrawRectangle(pen, 0, 0, c.Width - 1, c.Height - 1);
    }

    private static void WrapLabelsToPanel(Panel panel, params Label[] labels)
    {
        panel.ClientSizeChanged += (_, _) =>
        {
            int width = panel.ClientSize.Width - panel.Padding.Horizontal;
            foreach (Label label in labels)
            {
                var limit = new Size(Math.Max(1, width - label.Margin.Horizontal), 0);
                if (label.MaximumSize != limit)
                    label.MaximumSize = limit;
            }
        };
    }

    private Label CreateInfoCaption(string text) => new()
    {
        Text = text,
        AutoSize = true,
        ForeColor = Color.FromArgb(90, 102, 120),
        Font = new Font(Font, FontStyle.Bold),
        Margin = new Padding(0, 4, 8, 4),
    };

    private Label CreateInfoValue() => new()
    {
        Text = "-",
        AutoSize = true,
        ForeColor = Color.FromArgb(28, 36, 48),
        Margin = new Padding(0, 4, 16, 4),
    };

    private void AddInfoPair(TableLayoutPanel grid, int row, int col, string caption, Label valueLabel)
    {
        grid.Controls.Add(CreateInfoCaption(caption), col, row);
        grid.Controls.Add(valueLabel, col + 1, row);
    }

    private DataGridView CreateAdapterGrid()
    {
        var grid = new DataGridView
        {
            Dock = DockStyle.Fill,
            ReadOnly = true,
            AllowUserToAddRows = false,
            AllowUserToDeleteRows = false,
            AllowUserToResizeRows = false,
            RowHeadersVisible = false,
            SelectionMode = DataGridViewSelectionMode.FullRowSelect,
            MultiSelect = false,
            AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill,
            BackgroundColor = Color.White,
            BorderStyle = BorderStyle.FixedSingle,
            GridColor = Color.FromArgb(228, 233, 240),
            EnableHeadersVisualStyles = false,
        };

        grid.ColumnHeadersDefaultCellStyle.BackColor = Color.FromArgb(241, 244, 249);
        grid.ColumnHeadersDefaultCellStyle.ForeColor = Color.FromArgb(40, 50, 65);
        grid.ColumnHeadersDefaultCellStyle.Font = new Font("Malgun Gothic", 9f, FontStyle.Bold);
        grid.ColumnHeadersHeight = 30;
        grid.RowTemplate.Height = 28;

        grid.Columns.Add(new DataGridViewTextBoxColumn { Name = "Name", HeaderText = "연결명", FillWeight = 18 });
        grid.Columns.Add(new DataGridViewTextBoxColumn { Name = "Mode", HeaderText = "방식", FillWeight = 13 });
        grid.Columns.Add(new DataGridViewTextBoxColumn { Name = "IPv4", HeaderText = "IPv4 주소", FillWeight = 18 });
        grid.Columns.Add(new DataGridViewTextBoxColumn { Name = "Mask", HeaderText = "서브넷 마스크", FillWeight = 16 });
        grid.Columns.Add(new DataGridViewTextBoxColumn { Name = "Gateway", HeaderText = "기본 게이트웨이", FillWeight = 16 });
        grid.Columns.Add(new DataGridViewTextBoxColumn { Name = "Dns", HeaderText = "DNS 서버", FillWeight = 19 });
        grid.Columns.Add(new DataGridViewTextBoxColumn { Name = "Note", HeaderText = "비고", FillWeight = 12 });

        return grid;
    }

    private async Task RefreshDrivesAsync()
    {
        // ARCH_CONTRACT §8: refresh waits for any in-flight inspection & cleanup to complete.
        if (_runningInspection != null)
        {
            _inspectCts?.Cancel();
            SetActionStatus("진행 중인 조회 정리 완료 대기 중...");
            try { await _runningInspection; } catch { /* handled by caller */ }
        }

        _offlineDiskCount = null;
        ClearReportState();
        SetBusy(true, "Windows OS 드라이브 스캔 중...");

        try
        {
            var (scanned, offlineDiskCount) = await Task.Run(() => _driveCatalog.ScanWithDiskStatus(CancellationToken.None));
            _offlineDiskCount = offlineDiskCount;
            var (options, hiddenNonOs) = ReportPresenter.BuildDriveOptions(scanned);

            _driveCombo.BeginUpdate();
            try
            {
                _driveCombo.Items.Clear();
                foreach (ReportPresenter.DriveOption opt in options)
                    _driveCombo.Items.Add(opt);

                if (_driveCombo.Items.Count > 0)
                    _driveCombo.SelectedIndex = 0;
            }
            finally
            {
                _driveCombo.EndUpdate();
            }
            RenderWarnings();

            if (options.Count == 0)
            {
                SetActionStatus($"Windows OS가 감지된 드라이브가 없습니다. (비OS 드라이브 {hiddenNonOs}개)");
            }
            else
            {
                string extra = hiddenNonOs > 0 ? $" (비OS 드라이브 {hiddenNonOs}개 제외)" : string.Empty;
                SetActionStatus($"스캔 완료: {options.Count}개 대상 감지{extra}. [조회]를 눌러 시작하세요.");
            }
        }
        catch (Exception ex)
        {
            SetActionStatus($"드라이브 스캔 오류: {ex.Message}");
        }
        finally
        {
            SetBusy(false);
            UpdateActionButtons();
        }
    }

    private async Task InspectSelectedDriveAsync()
    {
        if (_isBusy || _waitingToClose || _driveCombo.SelectedItem is not ReportPresenter.DriveOption { CanInspect: true } option)
            return;

        ClearReportState();
        SetBusy(true, $"{option.Target.Root} 조회 중...");

        var cts = new CancellationTokenSource();
        _inspectCts = cts;
        Task<InspectionReport> task = _inspectionService.InspectAsync(option.Target, cts.Token);
        _runningInspection = task;

        try
        {
            InspectionReport report = await task;
            if (IsDisposed) return;

            // ARCH_CONTRACT §2: ignore stale generation results.
            if (report.Target.Generation != DriveCatalog.CurrentGeneration)
            {
                SetActionStatus("드라이브 목록이 갱신되어 이전 조회 결과를 표시하지 않았습니다.");
                return;
            }

            _currentReport = report;
            RenderReport(report);
            SetActionStatus($"{report.Target.Root} 조회 완료 ({report.ObservedAt:HH:mm:ss})");
        }
        catch (Exception ex)
        {
            if (!IsDisposed)
                SetActionStatus($"조회 중 예외 발생: {ex.Message}");
        }
        finally
        {
            _runningInspection = null;
            _inspectCts?.Dispose();
            _inspectCts = null;
            if (!IsDisposed)
            {
                SetBusy(false);
                UpdateActionButtons();
            }
        }
    }

    private void CancelInspection()
    {
        if (_inspectCts != null && !_inspectCts.IsCancellationRequested)
        {
            _inspectCts.Cancel();
            _cancelButton.Enabled = false;
            SetActionStatus("조회 취소 요청됨 — 하이브 정리 완료 대기 중...");
        }
    }

    private void OnSelectedDriveChanged()
    {
        if (_isBusy) return;
        ClearReportState();
        UpdateActionButtons();
    }

    private void ClearReportState()
    {
        _currentReport = null;
        _assetValueLabel.Text = "-";
        _assetValueLabel.ForeColor = Color.FromArgb(16, 42, 86);
        _assetSourceBadge.Text = "조회 대기";
        _assetSourceBadge.BackColor = Color.FromArgb(236, 240, 245);
        _assetSourceBadge.ForeColor = Color.FromArgb(72, 84, 100);

        _netBiosValue.Text = "-";
        _hostNameValue.Text = "-";
        _domainWorkgroupValue.Text = "-";
        _targetControlSetValue.Text = "-";
        _auxiliaryIdsValue.Text = "기본 미수집 (관리번호와 별도 · 대체 금지)";

        RenderWarnings();

        _adapterGrid.Rows.Clear();
        _adapterCountLabel.Text = string.Empty;

        SetReleaseIndicator(new ReportPresenter.ReleaseBadge("○ 대기 중", ReportPresenter.ReleaseTone.Neutral));
        UpdateActionButtons();
    }

    private void RenderReport(InspectionReport report)
    {
        // 1. Hero AssetNo
        _assetValueLabel.Text = ReportPresenter.FormatAssetValue(report.Asset);
        _assetSourceBadge.Text = ReportPresenter.FormatAssetSource(report.Asset);

        if (report.Asset.Value is not null)
        {
            _assetValueLabel.ForeColor = Color.FromArgb(13, 71, 161);
            _assetSourceBadge.BackColor = Color.FromArgb(227, 242, 253);
            _assetSourceBadge.ForeColor = Color.FromArgb(13, 71, 161);
        }
        else
        {
            _assetValueLabel.ForeColor = Color.FromArgb(140, 45, 45);
            _assetSourceBadge.BackColor = Color.FromArgb(253, 236, 236);
            _assetSourceBadge.ForeColor = Color.FromArgb(150, 38, 38);
        }

        // 2. Secondary info
        _netBiosValue.Text = ReportPresenter.FormatFieldValue(report.Names.NetBios);
        _hostNameValue.Text = ReportPresenter.FormatFieldValue(report.Names.HostName);
        _domainWorkgroupValue.Text = ReportPresenter.FormatDomainOrWorkgroup(report.Names.Domain, report.JoinFromLog);
        _targetControlSetValue.Text = ReportPresenter.FormatTargetAndControlSet(report.Target);
        _auxiliaryIdsValue.Text = "기본 미수집 (EquipCode/EmpNo는 관리번호와 별도 · 대체 금지)";

        // 3. Warning banner
        RenderWarnings(report);

        // 4. Adapter grid
        RefreshAdapterGrid();

        // 5. Release / safe-removal badge
        SetReleaseIndicator(ReportPresenter.FormatReleaseBadge(report));
    }

    private void RenderWarnings(InspectionReport? report = null)
    {
        List<string> warnings = report == null ? new List<string>() : ReportPresenter.BuildWarnings(report);
        if (_offlineDiskCount is > 0)
            warnings.Insert(0, $"오프라인 상태의 디스크 {_offlineDiskCount}개 감지됨 (디스크 관리에서 온라인 전환 필요)");
        if (report == null && _driveCombo.SelectedItem is ReportPresenter.DriveOption
            { Target.CanTemporarilyActivate: true })
            warnings.Add("볼륨이 오프라인 상태입니다. [조회]를 누르면 드라이브 문자 할당 없이 임시 온라인 전환 후 조회하고 자동으로 원래 상태로 되돌립니다.");
        if (_driveCombo.SelectedItem is ReportPresenter.DriveOption { CanInspect: false } option)
        {
            warnings.Add(option.DisplayText);
            if (option.Target.IsPartitionOffline)
                warnings.Add("Windows에서 파티션이 오프라인 상태입니다. 디스크 관리에서 볼륨을 탑재한 뒤 새로고침하세요.");
            else if (option.Entry.Status == Status.Locked)
                warnings.Add("Windows에서 볼륨 잠금을 해제한 뒤 새로고침하세요.");
        }

        _warningLabel.Text = string.Join(Environment.NewLine, warnings.Select(w => "• " + w));
        _warningBanner.Visible = warnings.Count > 0;
    }

    private void RefreshAdapterGrid()
    {
        _adapterGrid.Rows.Clear();
        if (_currentReport is null)
        {
            _adapterCountLabel.Text = string.Empty;
            return;
        }

        List<ReportPresenter.AdapterRow> rows = ReportPresenter.BuildAdapterRows(
            _currentReport, _hideNoIpCheckBox.Checked, out int totalCount, out int hiddenCount);

        foreach (ReportPresenter.AdapterRow r in rows)
        {
            int idx = _adapterGrid.Rows.Add(r.Name, r.ModeText, r.IPv4, r.SubnetMask, r.Gateway, r.Dns, r.Note);
            DataGridViewRow gridRow = _adapterGrid.Rows[idx];
            if (r.IsStatic)
            {
                gridRow.DefaultCellStyle.BackColor = Color.FromArgb(232, 244, 253);
                gridRow.DefaultCellStyle.SelectionBackColor = Color.FromArgb(190, 220, 248);
                gridRow.DefaultCellStyle.SelectionForeColor = Color.Black;
                gridRow.Cells["Mode"].Style.Font = new Font(Font, FontStyle.Bold);
                gridRow.Cells["Mode"].Style.ForeColor = Color.FromArgb(13, 71, 161);
                gridRow.Cells["IPv4"].Style.Font = new Font(Font, FontStyle.Bold);
            }
            else if (!r.HasIp)
            {
                gridRow.DefaultCellStyle.ForeColor = Color.FromArgb(130, 140, 152);
            }
        }

        _adapterCountLabel.Text = hiddenCount > 0
            ? $"표시 {rows.Count} / 전체 {totalCount} (IP 없음 {hiddenCount}개 숨김)"
            : $"표시 {rows.Count} / 전체 {totalCount}";
    }

    private void SetReleaseIndicator(ReportPresenter.ReleaseBadge badge)
    {
        switch (badge.Tone)
        {
            case ReportPresenter.ReleaseTone.Safe:
                _releaseStatusLabel.BackColor = Color.FromArgb(223, 245, 229);
                _releaseStatusLabel.ForeColor = Color.FromArgb(20, 110, 48);
                _releaseStatusLabel.Text = "● " + badge.Text;
                break;
            case ReportPresenter.ReleaseTone.Warning:
                _releaseStatusLabel.BackColor = Color.FromArgb(254, 230, 230);
                _releaseStatusLabel.ForeColor = Color.FromArgb(176, 24, 24);
                _releaseStatusLabel.Text = "▲ " + badge.Text;
                break;
            case ReportPresenter.ReleaseTone.Live:
                _releaseStatusLabel.BackColor = Color.FromArgb(227, 242, 253);
                _releaseStatusLabel.ForeColor = Color.FromArgb(13, 71, 161);
                _releaseStatusLabel.Text = "● " + badge.Text;
                break;
            default:
                _releaseStatusLabel.BackColor = Color.FromArgb(236, 240, 245);
                _releaseStatusLabel.ForeColor = Color.FromArgb(72, 84, 100);
                _releaseStatusLabel.Text = badge.Text;
                break;
        }
    }

    private void CopyAssetNo()
    {
        if (_currentReport?.Asset.Value is not { } hit)
            return;

        if (TrySetClipboardText(hit.Value))
            SetActionStatus("관리번호가 클립보드에 복사되었습니다.");
    }

    private void CopySummary()
    {
        if (_currentReport is null)
            return;

        string summary = ReportPresenter.BuildClipboardSummary(_currentReport);
        if (TrySetClipboardText(summary))
            SetActionStatus("전체 조회 요약이 클립보드에 복사되었습니다.");
    }

    private bool TrySetClipboardText(string text)
    {
        try
        {
            Clipboard.SetDataObject(text, copy: true, retryTimes: 5, retryDelay: 50);
            return true;
        }
        catch (ExternalException)
        {
            SetActionStatus("클립보드가 다른 프로그램에 의해 점유되어 복사에 실패했습니다. 다시 시도해 주세요.");
            return false;
        }
    }

    private async Task SaveCsvAsync()
    {
        if (_isBusy || _currentReport is null)
            return;

        InspectionReport report = _currentReport;
        SetBusy(true, "CSV 저장 중...");

        try
        {
            await Task.Run(() => _inventoryCsv.AppendBesideExecutable(report));
            string csvPath = Path.Combine(AppContext.BaseDirectory, "offline_pc_inventory.csv");
            SetActionStatus($"CSV 누적 저장 완료: {csvPath}");
        }
        catch (IOException ex) when (ex.Message.Contains("Target boundary", StringComparison.OrdinalIgnoreCase))
        {
            string msg = "안전 정책상 검사 대상 드라이브와 동일한 볼륨에는 CSV를 저장할 수 없습니다. 실행 파일을 다른 드라이브에 두고 실행해 주세요.";
            SetActionStatus(msg);
            MessageBox.Show(this, msg, "CSV 저장 거부 (읽기 전용 보호)", MessageBoxButtons.OK, MessageBoxIcon.Warning);
        }
        catch (Exception ex)
        {
            string msg = $"CSV 저장 실패: {ex.Message}";
            SetActionStatus(msg);
            MessageBox.Show(this, msg, "CSV 저장 오류", MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
        finally
        {
            SetBusy(false);
            UpdateActionButtons();
        }
    }

    private void SetBusy(bool busy, string? status = null)
    {
        _isBusy = busy;
        _driveCombo.Enabled = !busy;
        _refreshButton.Enabled = !busy;
        _inspectButton.Enabled = !busy && _driveCombo.SelectedItem is ReportPresenter.DriveOption { CanInspect: true };
        _cancelButton.Enabled = busy && _inspectCts != null;
        _progressBar.Visible = busy;

        if (busy)
        {
            _copyAssetButton.Enabled = false;
            _copySummaryButton.Enabled = false;
            _saveCsvButton.Enabled = false;
        }

        if (status != null)
            SetActionStatus(status);
    }

    private void UpdateActionButtons()
    {
        if (_isBusy) return;

        _inspectButton.Enabled = _driveCombo.SelectedItem is ReportPresenter.DriveOption { CanInspect: true };

        bool hasValidReport = _currentReport != null &&
                              !_currentReport.Issues.Any(i => i.Status is Status.Changed or Status.Cancelled);
        _copyAssetButton.Enabled = hasValidReport && _currentReport!.Asset.Value != null;
        _copySummaryButton.Enabled = hasValidReport;
        _saveCsvButton.Enabled = hasValidReport &&
                                 _currentReport!.Target.Mode != Mode.Sample &&
                                 _currentReport.Target.Generation == DriveCatalog.CurrentGeneration;
    }

    private void SetActionStatus(string text) => _actionStatusLabel.Text = text;

    private async void OnFormClosingAsync(object? sender, FormClosingEventArgs e)
    {
        Task<InspectionReport>? inspection = _runningInspection;
        Task? save = _runningCsvSave;
        if (_canCloseNow || (!_waitingToClose && inspection == null && save == null)) return;

        e.Cancel = true;
        if (_waitingToClose) return;
        _waitingToClose = true;
        _inspectCts?.Cancel();
        SetActionStatus("종료 전 진행 중인 작업 완료 대기 중...");

        // Even a completed worker must finish the current FormClosing dispatch before Close().
        await Task.Yield();
        InspectionReport? report = _currentReport;
        try
        {
            if (inspection != null) report = await inspection;
            if (save != null) await save;
        }
        catch { /* Operation handlers already report failures. */ }

        if (IsDisposed) return;
        if (report?.Release is { State: ReleaseState.Warning } release)
            MessageBox.Show(this, ReportPresenter.FormatUnloadWarning(release), "SYSTEM 하이브 언로드 경고",
                MessageBoxButtons.OK, MessageBoxIcon.Warning);

        _canCloseNow = true;
        Close();
    }
}
