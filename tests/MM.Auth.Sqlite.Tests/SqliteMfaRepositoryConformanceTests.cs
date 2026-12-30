using MM.Auth.Testing;

namespace MM.Auth.Sqlite.Tests;

/// <summary>
/// The SQLite adapter against one case of the shared behavioural contract: a backup code belongs
/// to one subject only.
/// </summary>
public sealed class SqliteMfaRepositoryConformanceTests
{
    [Fact]
    public async Task A_backup_code_does_not_work_for_another_subject()
    {
        using var contract = new Contract();
        await contract.A_backup_code_does_not_work_for_another_subject();
    }

    // Not public, so xunit does not discover the other cases it inherits.
    private sealed class Contract : MfaRepositoryConformanceTests, IDisposable
    {
        private static readonly MfaOptions Options = new MfaOptions
        {
            Issuer = "MyApp",
            ProtectionContext = "MyApp.Auth",
            TablePrefix = "app_",
        }.Validate();

        private readonly TestDb _db = new(Options);

        protected override IMfaRepository CreateRepository() => new SqliteMfaRepository(_db, Options);

        public void Dispose() => _db.Dispose();
    }
}
