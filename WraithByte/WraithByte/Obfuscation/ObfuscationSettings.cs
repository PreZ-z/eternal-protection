namespace WraithByte.Obfuscation
{
    public class ObfuscationSettings
    {
        public BuildStatistics Statistics { get; internal set; } = new();
        public string LuacPath { get; set; }
        public string DarkluaPath { get; set; }
        public int MaxSourceBytes { get; set; } = 8 * 1024 * 1024;
        public int MaxOutputBytes { get; set; } = 64 * 1024 * 1024;
        public int ToolTimeoutSeconds { get; set; } = 60;
        public bool ControlFlowObfuscation { get; set; } = true;
        public bool ExperimentalSourceFlattening { get; set; } = false;
        public bool EncryptStrings;
        public int DecryptTableLen;
        public bool ExtraCompression;

        public bool EnhancedSecurity;
        public bool DynamicOpcodeStructure;
        public int VariantsPerHandler { get; set; } = 4;

        public string Watermark;
        public string TargetPlatform { get; set; } = "Luau";

        public ObfuscationSettings()
        {
            Watermark = "WraithByte";
            EncryptStrings = true;
            ExtraCompression = false;
            EnhancedSecurity = true;
            DecryptTableLen = 500;
            DynamicOpcodeStructure = true;
            TargetPlatform = "Luau";
        }
    }
}