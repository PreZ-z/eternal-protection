namespace WraithByte.Compiler.Binding.Objects
{
    public sealed class LuaUserData
    {
        private readonly LuaBinding _binding;

        private readonly nint _reference;

        public LuaUserData(nint reference, LuaBinding binding)
        {
            _binding = binding;

            _reference = reference;
        }

        public override int GetHashCode() => (int)_reference;

        public override string ToString() => _binding.AsString(this);
    }
}