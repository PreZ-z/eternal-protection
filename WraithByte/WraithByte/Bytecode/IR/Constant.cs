namespace WraithByte.Bytecode.IR
{
    public class Constant
    {
        public dynamic? Data;
        public int EncryptionForm;

        public bool IsEncrypted = false;

        public bool TamperConstant = false;

        public bool IsGateBlob = false;

        public ConstantType Type;
    }
}