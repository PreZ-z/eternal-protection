using System.Collections;
using System.Collections.Generic;

namespace WraithByte.Compiler.Binding.Objects
{
    public sealed class LuaTable : IEnumerable
    {
        private readonly LuaBinding _binding;

        private readonly int _reference;

        public LuaTable(int reference, LuaBinding binding)
        {
            _binding = binding;

            _reference = reference;
        }

        public Dictionary<object, object> Dictionary => _binding.GetDictionaryFromTable(this);

        public IEnumerator GetEnumerator() => Dictionary.GetEnumerator();

        public override int GetHashCode() => _reference;

        public override string ToString() => _binding.AsString(this);
    }
}