using Microsoft.AspNetCore.Components.WebAssembly.Hosting;
using System.Text;

Encoding.RegisterProvider(CodePagesEncodingProvider.Instance);

var builder = WebAssemblyHostBuilder.CreateDefault(args);
builder.RootComponents.Add<WraithByte.Wasm.App>("#app");

await builder.Build().RunAsync();
