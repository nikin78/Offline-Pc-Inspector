using System.Text;
using OfflinePcInspector.Core;

namespace OfflinePcInspector.UI;

internal static class Program
{
    [STAThread]
    private static void Main()
    {
        Environment.CurrentDirectory = Environment.SystemDirectory;

        // AGENTS.md §3 / ARCH_CONTRACT §1: register CP949 before any file access.
        Encoding.RegisterProvider(CodePagesEncodingProvider.Instance);

        ApplicationConfiguration.Initialize();

        IDriveCatalog driveCatalog = new DriveCatalog();
        IInspectionService inspectionService = new InspectionService();
        IInventoryCsv inventoryCsv = new InventoryCsv();

        Application.Run(new MainForm(driveCatalog, inspectionService, inventoryCsv));
    }
}
