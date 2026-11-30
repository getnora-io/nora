// What NuGet reads from every file of nuspec/ and nupkg/: NuspecReader.GetId()/GetVersion() for a
// manifest, PackageArchiveReader.GetIdentity() and GetNuspecFile() for an archive. One row per
// file, sorted: name, then `[id]|normalized version[|manifest]` or `ERROR <exception type>`.
using System; using System.IO; using System.Linq; using NuGet.Packaging;
var dir = args[0];
var rows = new System.Collections.Generic.List<string>();
foreach (var f in Directory.GetFiles(Path.Combine(dir, "nuspec"), "*.nuspec")) {
  string r;
  try { var n = new NuspecReader(File.OpenRead(f)); r = $"[{n.GetId()}]|{n.GetVersion().ToNormalizedString()}"; }
  catch (Exception e) { r = "ERROR " + e.GetType().Name; }
  rows.Add($"{Path.GetFileNameWithoutExtension(f)}\t{r}");
}
foreach (var f in Directory.GetFiles(Path.Combine(dir, "nupkg"), "*.nupkg")) {
  string r;
  try { using var p = new PackageArchiveReader(File.OpenRead(f)); var id = p.GetIdentity(); r = $"[{id.Id}]|{id.Version.ToNormalizedString()}|{p.GetNuspecFile()}"; }
  catch (Exception e) { r = "ERROR " + e.GetType().Name + ": " + e.Message.Split('\n')[0]; }
  rows.Add($"{Path.GetFileNameWithoutExtension(f)}\t{r}");
}
rows.Sort(StringComparer.Ordinal);
foreach (var row in rows) Console.WriteLine(row);
