using WraithByte.Bytecode.IR;
using System.Security.Cryptography;

namespace WraithByte.Obfuscation
{
    public abstract class VOpcode
    {
        public int VIndex;

        public Instruction Previous;
        public abstract string OverrideString { get; set; }

        public abstract bool IsInstruction(Instruction instruction);

        public abstract string GetObfuscated(ObfuscationContext context);

        public virtual void Mutate(Instruction instruction)
        { }

        // Returns multiple functionally equivalent handler implementations.
        // Generator picks one at random each build — different code, same behavior.
        public virtual string[] GetHandlerVariants(ObfuscationContext context) =>
            new[] { GetObfuscated(context) };

        public string SelectVariant(ObfuscationContext context)
        {
            var variants = GetHandlerVariants(context);
            return variants[RandomNumberGenerator.GetInt32(variants.Length)];
        }
    }
}