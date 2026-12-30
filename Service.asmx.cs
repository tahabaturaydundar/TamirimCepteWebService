using System;
using System.Collections.Generic;
using System.Data;
using System.Data.SqlClient;
using System.Web.Services;
using CihazServis.WebService.Classes;
using CihazServis.WebService.Models;
using System.Net.Mail;
using System.Security.Cryptography;
using System.Text;
using System.Web.Services.Protocols;
using System.Text.RegularExpressions;
using TamirimCepte.WebServiceSecurity;

namespace CihazServis.WebService
{
    [WebService(Namespace = "https://cihazservis.local/webservice/")]
    [WebServiceBinding(ConformsTo = WsiProfiles.BasicProfile1_1)]
    public class Service : System.Web.Services.WebService
    {
        // PasswordHasher: Models/PasswordHasher.cs içindeki tek kopya kullanılır (TamirimCepte.WebServiceSecurity).

        private const string GenericLoginError = "Kullanıcı adı veya parola hatalı.";
        private static readonly Regex UserNamePattern = new Regex("^[A-Za-z0-9._-]{3,50}$", RegexOptions.Compiled);
        private static readonly Regex PhonePattern = new Regex(@"^[0-9+()\-\s]{7,30}$", RegexOptions.Compiled);
        // Kullanıcı bulunamadığında da aynı maliyette doğrulama yapılır (kullanıcı adı tahminini zorlaştırır).
        private static readonly Lazy<string> DummyHash = new Lazy<string>(() => PasswordHasher.HashPassword("zamanlama-korumasi-parolasi"));

        /// <summary>Art arda hatalı girişleri sınırlar (kaba kuvvet koruması). Bellekte tutulur; uygulama yeniden başlayınca sıfırlanır.</summary>
        private static class LoginThrottle
        {
            private const int MaxFailures = 5;
            private static readonly TimeSpan LockDuration = TimeSpan.FromMinutes(5);
            private static readonly TimeSpan FailureWindow = TimeSpan.FromMinutes(15);
            private static readonly Dictionary<string, Attempt> attempts = new Dictionary<string, Attempt>();
            private static readonly object sync = new object();

            private sealed class Attempt { public int Failures; public DateTime FirstFailureUtc; public DateTime BlockedUntilUtc; }

            public static bool IsBlocked(string key)
            {
                lock (sync)
                {
                    Attempt a;
                    return attempts.TryGetValue(key, out a) && a.BlockedUntilUtc > DateTime.UtcNow;
                }
            }

            public static void Fail(string key)
            {
                lock (sync)
                {
                    DateTime now = DateTime.UtcNow;
                    if (attempts.Count > 5000) Cleanup(now);
                    Attempt a;
                    if (!attempts.TryGetValue(key, out a) || now - a.FirstFailureUtc > FailureWindow)
                    {
                        a = new Attempt { FirstFailureUtc = now };
                        attempts[key] = a;
                    }
                    a.Failures++;
                    if (a.Failures >= MaxFailures)
                    {
                        a.BlockedUntilUtc = now + LockDuration;
                        a.Failures = 0;
                        a.FirstFailureUtc = now;
                    }
                }
            }

            public static void Reset(string key)
            {
                lock (sync) { attempts.Remove(key); }
            }

            private static void Cleanup(DateTime now)
            {
                List<string> old = new List<string>();
                foreach (KeyValuePair<string, Attempt> pair in attempts)
                    if (pair.Value.BlockedUntilUtc < now && now - pair.Value.FirstFailureUtc > FailureWindow) old.Add(pair.Key);
                foreach (string key in old) attempts.Remove(key);
            }
        }

        [WebMethod(Description = "Servisin çalıştığını ve ASMX uç noktasının erişilebilir olduğunu kontrol eder.")]
        public string Ping()
        {
            return "CihazServis.WebService çalışıyor.";
        }

        [WebMethod(Description = "Kullanıcı adı ve parola ile giriş yapar. Başarılıysa oturum anahtarı (Token) döner; sonraki çağrılarda X-Auth-Token HTTP başlığıyla gönderilir.")]
        public LoginResult Login(string userName, string password)
        {
            if (string.IsNullOrWhiteSpace(userName) || string.IsNullOrEmpty(password) || userName.Length > 50 || password.Length > 128)
                return LoginResult.Fail(GenericLoginError);

            string name = userName.Trim();
            string ip = (Context != null && Context.Request != null) ? Context.Request.UserHostAddress : "";
            string throttleKey = name.ToLowerInvariant() + "|" + ip;
            if (LoginThrottle.IsBlocked(throttleKey))
                return LoginResult.Fail("Çok fazla hatalı deneme yapıldı. Lütfen birkaç dakika sonra tekrar deneyin.");

            bool found = false;
            bool isActive = false;
            string storedHash = null;
            LoginResult ok = null;
            try
            {
                using (SqlConnection connection = SqlDb.CreateConnection())
                using (SqlCommand command = SqlDb.CreateStoredProcedure(connection, SQL_CONSTANTS.SP_CHECK_LOGIN))
                {
                    command.Parameters.Add("@UserName", SqlDbType.NVarChar, 50).Value = name;
                    connection.Open();
                    using (SqlDataReader reader = command.ExecuteReader())
                    {
                        if (reader.Read())
                        {
                            found = true;
                            isActive = !HasColumn(reader, "IsActive") || GetBool(reader, "IsActive");
                            storedHash = GetString(reader, "PasswordHash");
                            ok = new LoginResult
                            {
                                Success = true,
                                UserId = GetInt(reader, "UserId"),
                                UserName = GetString(reader, "UserName"),
                                FullName = GetString(reader, "FullName"),
                                RoleName = GetString(reader, "RoleName"),
                                BranchId = GetNullableInt(reader, "BranchId"),
                                MustChangePassword = GetBool(reader, "MustChangePassword"),
                                Message = "Giriş başarılı."
                            };
                        }
                    }
                }
            }
            catch (SqlException ex)
            {
                System.Diagnostics.Trace.TraceError("Login SQL hatası: " + ex);
                return LoginResult.Fail("Giriş şu anda gerçekleştirilemiyor. Lütfen daha sonra tekrar deneyin.");
            }

            bool valid = PasswordHasher.VerifyPassword(password, found ? storedHash : DummyHash.Value);
            if (!found || !valid)
            {
                LoginThrottle.Fail(throttleKey);
                return LoginResult.Fail(GenericLoginError);
            }

            // Parola doğru; hesap pasifse (ör. onay bekleyen bayi) açık mesaj verilir.
            if (!isActive)
                return LoginResult.Fail("Hesabınız henüz aktif değil. Bayi başvurusu yaptıysanız yönetici onayı bekleniyor; aksi halde destek ile iletişime geçin.");

            LoginThrottle.Reset(throttleKey);

            string token = NewToken();
            byte[] tokenHash = HashToken(token);
            try
            {
                Exec(SQL_CONSTANTS.SP_CREATE_SESSION, c =>
                {
                    c.Parameters.Add("@TokenHash", SqlDbType.Binary, 32).Value = tokenHash;
                    c.Parameters.Add("@UserId", SqlDbType.Int).Value = ok.UserId;
                    c.Parameters.Add("@ExpiresAt", SqlDbType.DateTime2).Value = DateTime.UtcNow.AddHours(SessionHours);
                });
            }
            catch (SqlException ex)
            {
                System.Diagnostics.Trace.TraceError("Oturum oluşturma hatası: " + ex);
                return LoginResult.Fail("Giriş şu anda gerçekleştirilemiyor. Lütfen daha sonra tekrar deneyin.");
            }
            ok.Token = token;
            return ok;
        }

        [WebMethod(Description = "Yeni müşteri hesabı oluşturur. Parola sunucuda PBKDF2 ile özetlenir; rol her zaman Customer'dır.")]
        public ServiceResult Register(string userName, string fullName, string email, string phone, string password)
        {
            userName = (userName ?? "").Trim();
            fullName = (fullName ?? "").Trim();
            email = (email ?? "").Trim();
            phone = (phone ?? "").Trim();

            if (!UserNamePattern.IsMatch(userName))
                return ServiceResult.Fail("Kullanıcı adı 3-50 karakter olmalı; yalnızca harf, rakam, nokta, tire ve alt çizgi içerebilir.");
            if (fullName.Length < 2 || fullName.Length > 120)
                return ServiceResult.Fail("Ad soyad 2 ile 120 karakter arasında olmalıdır.");
            if (!IsValidEmail(email))
                return ServiceResult.Fail("Geçerli bir e-posta adresi girin.");
            if (phone.Length > 0 && !PhonePattern.IsMatch(phone))
                return ServiceResult.Fail("Telefon numarası geçerli değil.");
            if (string.IsNullOrEmpty(password) || password.Length < 8 || password.Length > 128)
                return ServiceResult.Fail("Parola 8 ile 128 karakter arasında olmalıdır.");
            if (string.Equals(password, userName, StringComparison.OrdinalIgnoreCase))
                return ServiceResult.Fail("Parola kullanıcı adıyla aynı olamaz.");

            return CreateUser("Customer", null, fullName, email, phone.Length == 0 ? null : phone,
                PasswordHasher.HashPassword(password), userName);
        }

        [WebMethod(Description = "E-posta adresiyle kullanıcı kaydını getirir. Parola özeti döndürülmez.")]
        public User GetUserByEmail(string email)
        {
            RequireSession("SystemAdmin");
            if (string.IsNullOrWhiteSpace(email))
                throw new ArgumentException("E-posta boş olamaz.", "email");

            using (SqlConnection connection = SqlDb.CreateConnection())
            using (SqlCommand command = SqlDb.CreateStoredProcedure(connection, SQL_CONSTANTS.SP_GET_USER))
            {
                command.Parameters.Add("@Email", SqlDbType.NVarChar, 150).Value = email.Trim();
                command.Parameters.Add("@UserId", SqlDbType.Int).Value = DBNull.Value;
                connection.Open();

                using (SqlDataReader reader = command.ExecuteReader())
                {
                    if (!reader.Read()) return null;
                    return MapUser(reader);
                }
            }
        }

        [WebMethod(Description = "Müşteriye ait servis kayıtlarını getirir.")]
        public List<ServiceTicket> GetCustomerTickets(int customerUserId)
        {
            if (customerUserId <= 0) throw new ArgumentOutOfRangeException("customerUserId");
            SessionInfo session = RequireSession();
            if (!CanAccessCustomer(session, customerUserId)) throw MakeFault("Bu müşterinin kayıtlarına erişim yetkiniz yok.", false);

            List<ServiceTicket> items = new List<ServiceTicket>();
            using (SqlConnection connection = SqlDb.CreateConnection())
            using (SqlCommand command = SqlDb.CreateStoredProcedure(connection, SQL_CONSTANTS.SP_GET_CUSTOMER_TICKETS))
            {
                command.Parameters.Add("@CustomerUserId", SqlDbType.Int).Value = customerUserId;
                connection.Open();
                using (SqlDataReader reader = command.ExecuteReader())
                    while (reader.Read()) items.Add(MapTicket(reader));
            }
            if (session.RoleName == "Customer")
            {
                // Müşteri yalnızca durum bilgisini görür; maliyet ve iç notlar gizlenir.
                foreach (ServiceTicket t in items) { t.LaborCost = 0; t.PartsCost = 0; t.TotalCost = 0; t.TechnicianNotes = null; }
            }
            return items;
        }

        [WebMethod(Description = "Teknisyene atanmış servis kayıtlarını getirir.")]
        public List<ServiceTicket> GetTechnicianTickets(int technicianUserId)
        {
            if (technicianUserId <= 0) throw new ArgumentOutOfRangeException("technicianUserId");
            SessionInfo session = RequireSession("SystemAdmin", "Technician");
            if (session.RoleName == "Technician" && session.UserId != technicianUserId) throw MakeFault("Bu kayıtlara erişim yetkiniz yok.", false);

            List<ServiceTicket> items = new List<ServiceTicket>();
            using (SqlConnection connection = SqlDb.CreateConnection())
            using (SqlCommand command = SqlDb.CreateStoredProcedure(connection, SQL_CONSTANTS.SP_GET_TECHNICIAN_TICKETS))
            {
                command.Parameters.Add("@TechnicianUserId", SqlDbType.Int).Value = technicianUserId;
                connection.Open();
                using (SqlDataReader reader = command.ExecuteReader())
                    while (reader.Read()) items.Add(MapTicket(reader));
            }
            return items;
        }

        [WebMethod(Description = "Yeni kullanıcı oluşturur. PasswordHash alanına düz parola değil, güvenli parola özeti verilmelidir. Yalnızca Customer rolü oluşturulabilir.")]
        public ServiceResult InsertUser(string roleName, int? branchId, string fullName,
            string email, string phone, string passwordHash)
        {
            RequireSession("SystemAdmin");
            if (string.IsNullOrWhiteSpace(fullName) || string.IsNullOrWhiteSpace(email) ||
                string.IsNullOrWhiteSpace(passwordHash))
                return ServiceResult.Fail("Ad, e-posta ve parola özeti zorunludur.");

            // Güvenlik: anonim çağrıyla yönetici/teknisyen hesabı açılmasını engeller.
            if (string.IsNullOrWhiteSpace(roleName)) roleName = "Customer";
            if (!string.Equals(roleName.Trim(), "Customer", StringComparison.OrdinalIgnoreCase))
                return ServiceResult.Fail("Bu rol ile kullanıcı oluşturulamaz.");

            return CreateUser("Customer", branchId, fullName.Trim(), email.Trim(), phone, passwordHash, null);
        }

        private static ServiceResult CreateUser(string roleName, int? branchId, string fullName,
            string email, string phone, string passwordHash, string userName)
        {
            try
            {
                using (SqlConnection connection = SqlDb.CreateConnection())
                using (SqlCommand command = SqlDb.CreateStoredProcedure(connection, SQL_CONSTANTS.SP_INSERT_USER))
                {
                    command.Parameters.Add("@RoleName", SqlDbType.NVarChar, 50).Value = (object)roleName ?? DBNull.Value;
                    command.Parameters.Add("@BranchId", SqlDbType.Int).Value = (object)branchId ?? DBNull.Value;
                    command.Parameters.Add("@FullName", SqlDbType.NVarChar, 150).Value = fullName;
                    command.Parameters.Add("@Email", SqlDbType.NVarChar, 254).Value = email;
                    command.Parameters.Add("@Phone", SqlDbType.NVarChar, 30).Value = (object)phone ?? DBNull.Value;
                    command.Parameters.Add("@PasswordHash", SqlDbType.NVarChar, 500).Value = passwordHash;
                    // @UserName yalnızca Register için gönderilir (eski InsertUser çağrıları bozulmaz).
                    if (userName != null)
                        command.Parameters.Add("@UserName", SqlDbType.NVarChar, 50).Value = userName;
                    connection.Open();
                    using (SqlDataReader reader = command.ExecuteReader())
                    {
                        if (reader.Read())
                        {
                            int newId = Convert.ToInt32(reader["UserId"]);
                            return new ServiceResult { Success = true, Message = "Kullanıcı oluşturuldu.", NewId = newId };
                        }
                    }
                }
                return ServiceResult.Fail("Kullanıcı oluşturulamadı.");
            }
            catch (SqlException ex)
            {
                // 50001 / 50006: stored procedure'ün kullanıcıya gösterilebilir kendi mesajları.
                if (ex.Number == 50001 || ex.Number == 50006) return ServiceResult.Fail(ex.Message);
                if (ex.Number == 2601 || ex.Number == 2627) return ServiceResult.Fail("Bu e-posta adresi veya kullanıcı adı zaten kayıtlı.");
                System.Diagnostics.Trace.TraceError("CreateUser SQL hatası: " + ex);
                return ServiceResult.Fail("Kayıt şu anda oluşturulamadı. Lütfen daha sonra tekrar deneyin.");
            }
        }

        private static bool IsValidEmail(string email)
        {
            if (string.IsNullOrWhiteSpace(email) || email.Length > 254) return false;
            int at = email.IndexOf('@');
            if (at <= 0 || email.IndexOf('.', at) < 0) return false;
            try
            {
                MailAddress address = new MailAddress(email);
                return string.Equals(address.Address, email, StringComparison.OrdinalIgnoreCase);
            }
            catch (FormatException) { return false; }
        }

        // =====================================================================
        //  OTURUM, YETKİ ve YARDIMCILAR
        // =====================================================================
        private const int SessionHours = 12;
        private static readonly string[] AllowedStatuses = { "Received", "Diagnosis", "WaitingApproval", "WaitingParts", "InRepair", "Testing", "ReadyForPickup", "Delivered", "Cancelled" };
        private static readonly string[] AllowedDeviceTypes = { "Phone", "Tablet" };

        private sealed class SessionInfo
        {
            public int UserId;
            public string UserName;
            public string FullName;
            public string RoleName;
            public int? BranchId;
            public byte[] TokenHash;
        }

        private sealed class IdRow
        {
            public int Id;
            public int Id2;
            public string Text;
        }

        private static SoapException MakeFault(string message, bool server)
        {
            return new SoapException(message, server ? SoapException.ServerFaultCode : SoapException.ClientFaultCode);
        }

        private static SoapException DbFault(SqlException ex)
        {
            System.Diagnostics.Trace.TraceError("SQL hatası: " + ex);
            return MakeFault("Veritabanı işlemi tamamlanamadı. Lütfen daha sonra tekrar deneyin.", true);
        }

        /// <summary>Prosedürün kendi (50000+) mesajlarını kullanıcıya gösterir, diğer SQL hatalarını gizler.</summary>
        private static string SqlUserMessage(SqlException ex, string fallback)
        {
            if (ex.Number >= 50000 && ex.Number < 60000) return ex.Message;
            if (ex.Number == 2601 || ex.Number == 2627) return "Bu bilgiler zaten kayıtlı (e-posta, kullanıcı adı veya seri numarası tekrarlanıyor).";
            System.Diagnostics.Trace.TraceError("SQL hatası: " + ex);
            return fallback;
        }

        private static byte[] HashToken(string token)
        {
            using (SHA256 sha = SHA256.Create()) return sha.ComputeHash(Encoding.UTF8.GetBytes(token));
        }

        private static string NewToken()
        {
            byte[] bytes = new byte[32];
            using (RNGCryptoServiceProvider rng = new RNGCryptoServiceProvider()) rng.GetBytes(bytes);
            StringBuilder sb = new StringBuilder(64);
            foreach (byte b in bytes) sb.Append(b.ToString("x2"));
            return sb.ToString();
        }

        private static string GenerateTempPassword()
        {
            const string alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
            byte[] bytes = new byte[12];
            using (RNGCryptoServiceProvider rng = new RNGCryptoServiceProvider()) rng.GetBytes(bytes);
            StringBuilder sb = new StringBuilder(12);
            foreach (byte b in bytes) sb.Append(alphabet[b % alphabet.Length]);
            return sb.ToString();
        }

        private static void Exec(string procedure, Action<SqlCommand> bind)
        {
            using (SqlConnection connection = SqlDb.CreateConnection())
            using (SqlCommand command = SqlDb.CreateStoredProcedure(connection, procedure))
            {
                if (bind != null) bind(command);
                connection.Open();
                command.ExecuteNonQuery();
            }
        }

        private static List<T> QueryList<T>(string procedure, Action<SqlCommand> bind, Func<SqlDataReader, T> map)
        {
            List<T> list = new List<T>();
            using (SqlConnection connection = SqlDb.CreateConnection())
            using (SqlCommand command = SqlDb.CreateStoredProcedure(connection, procedure))
            {
                if (bind != null) bind(command);
                connection.Open();
                using (SqlDataReader reader = command.ExecuteReader())
                    while (reader.Read()) list.Add(map(reader));
            }
            return list;
        }

        private static T QueryFirst<T>(string procedure, Action<SqlCommand> bind, Func<SqlDataReader, T> map) where T : class
        {
            using (SqlConnection connection = SqlDb.CreateConnection())
            using (SqlCommand command = SqlDb.CreateStoredProcedure(connection, procedure))
            {
                if (bind != null) bind(command);
                connection.Open();
                using (SqlDataReader reader = command.ExecuteReader())
                    return reader.Read() ? map(reader) : null;
            }
        }

        private SessionInfo RequireSession(params string[] roles)
        {
            string token = (Context != null && Context.Request != null) ? Context.Request.Headers["X-Auth-Token"] : null;
            if (string.IsNullOrWhiteSpace(token) || token.Length > 128)
                throw MakeFault("Oturum geçersiz veya süresi dolmuş. Lütfen yeniden giriş yapın.", false);

            byte[] hash = HashToken(token.Trim());
            SessionInfo session;
            try
            {
                session = QueryFirst<SessionInfo>(SQL_CONSTANTS.SP_GET_SESSION,
                    c => c.Parameters.Add("@TokenHash", SqlDbType.Binary, 32).Value = hash,
                    r => new SessionInfo
                    {
                        UserId = GetInt(r, "UserId"),
                        UserName = GetString(r, "UserName"),
                        FullName = GetString(r, "FullName"),
                        RoleName = GetString(r, "RoleName"),
                        BranchId = GetNullableInt(r, "BranchId"),
                        TokenHash = hash
                    });
            }
            catch (SqlException ex) { throw DbFault(ex); }

            if (session == null)
                throw MakeFault("Oturum geçersiz veya süresi dolmuş. Lütfen yeniden giriş yapın.", false);
            if (roles != null && roles.Length > 0 && Array.IndexOf(roles, session.RoleName) < 0)
                throw MakeFault("Bu işlem için yetkiniz yok.", false);
            return session;
        }

        private static SessionInfo GetScope(int userId)
        {
            try
            {
                return QueryFirst<SessionInfo>(SQL_CONSTANTS.SP_GET_USER_SCOPE,
                    c => c.Parameters.Add("@UserId", SqlDbType.Int).Value = userId,
                    r => new SessionInfo { UserId = GetInt(r, "UserId"), RoleName = GetString(r, "RoleName"), BranchId = GetNullableInt(r, "BranchId") });
            }
            catch (SqlException ex) { throw DbFault(ex); }
        }

        /// <summary>Oturumdaki kullanıcı bu müşterinin verisine erişebilir mi?</summary>
        private static bool CanAccessCustomer(SessionInfo actor, int customerUserId)
        {
            if (actor.RoleName == "SystemAdmin") return true;
            if (actor.RoleName == "Customer") return actor.UserId == customerUserId;
            if (actor.RoleName == "BranchAdmin" && actor.BranchId.HasValue)
            {
                SessionInfo customer = GetScope(customerUserId);
                return customer != null && customer.RoleName == "Customer" && customer.BranchId.HasValue && customer.BranchId.Value == actor.BranchId.Value;
            }
            return false;
        }

        private static string MakeUserNameBase(string email)
        {
            int at = email.IndexOf('@');
            string local = (at > 0 ? email.Substring(0, at) : email).ToLowerInvariant();
            local = Regex.Replace(local, "[^a-z0-9._-]", "");
            if (local.Length < 3) local = "musteri";
            return local.Length > 40 ? local.Substring(0, 40) : local;
        }

        private static AdminUser MapAdminUser(SqlDataReader r)
        {
            return new AdminUser
            {
                UserId = GetInt(r, "UserId"),
                UserName = GetString(r, "UserName"),
                FullName = GetString(r, "FullName"),
                Email = GetString(r, "Email"),
                Phone = GetString(r, "Phone"),
                RoleName = GetString(r, "RoleName"),
                BranchId = GetNullableInt(r, "BranchId"),
                BranchName = GetString(r, "BranchName"),
                IsActive = GetBool(r, "IsActive"),
                MustChangePassword = GetBool(r, "MustChangePassword"),
                CreatedAt = GetNullableDateTime(r, "CreatedAt")
            };
        }

        // =====================================================================
        //  HESAP: oturum, parola, bayi başvurusu
        // =====================================================================
        [WebMethod(Description = "Oturumu kapatır (sunucudaki oturum anahtarını siler).")]
        public ServiceResult Logout()
        {
            SessionInfo s = RequireSession();
            try { Exec(SQL_CONSTANTS.SP_REVOKE_SESSION, c => c.Parameters.Add("@TokenHash", SqlDbType.Binary, 32).Value = s.TokenHash); }
            catch (SqlException ex) { throw DbFault(ex); }
            return ServiceResult.Ok("Oturum kapatıldı.");
        }

        [WebMethod(Description = "Oturum açmış kullanıcının parolasını değiştirir. Diğer oturumları kapatır.")]
        public ServiceResult ChangePassword(string currentPassword, string newPassword)
        {
            SessionInfo s = RequireSession();
            if (string.IsNullOrEmpty(currentPassword) || currentPassword.Length > 128) return ServiceResult.Fail("Mevcut parolanızı girin.");
            if (string.IsNullOrEmpty(newPassword) || newPassword.Length < 8 || newPassword.Length > 128) return ServiceResult.Fail("Yeni parola 8 ile 128 karakter arasında olmalıdır.");
            if (newPassword == currentPassword) return ServiceResult.Fail("Yeni parola mevcut parolayla aynı olamaz.");
            if (string.Equals(newPassword, s.UserName, StringComparison.OrdinalIgnoreCase)) return ServiceResult.Fail("Parola kullanıcı adıyla aynı olamaz.");

            string key = "chg|" + s.UserId;
            if (LoginThrottle.IsBlocked(key)) return ServiceResult.Fail("Çok fazla hatalı deneme yapıldı. Lütfen birkaç dakika sonra tekrar deneyin.");
            try
            {
                IdRow stored = QueryFirst<IdRow>(SQL_CONSTANTS.SP_GET_PASSWORD_HASH,
                    c => c.Parameters.Add("@UserId", SqlDbType.Int).Value = s.UserId,
                    r => new IdRow { Text = GetString(r, "PasswordHash") });
                if (stored == null || !PasswordHasher.VerifyPassword(currentPassword, stored.Text))
                {
                    LoginThrottle.Fail(key);
                    return ServiceResult.Fail("Mevcut parola hatalı.");
                }
                LoginThrottle.Reset(key);
                string newHash = PasswordHasher.HashPassword(newPassword);
                Exec(SQL_CONSTANTS.SP_SET_PASSWORD, c =>
                {
                    c.Parameters.Add("@UserId", SqlDbType.Int).Value = s.UserId;
                    c.Parameters.Add("@PasswordHash", SqlDbType.NVarChar, 500).Value = newHash;
                    c.Parameters.Add("@MustChange", SqlDbType.Bit).Value = false;
                });
                Exec(SQL_CONSTANTS.SP_REVOKE_USER_SESSIONS, c =>
                {
                    c.Parameters.Add("@UserId", SqlDbType.Int).Value = s.UserId;
                    c.Parameters.Add("@KeepTokenHash", SqlDbType.Binary, 32).Value = s.TokenHash;
                });
            }
            catch (SqlException ex)
            {
                System.Diagnostics.Trace.TraceError("ChangePassword hatası: " + ex);
                return ServiceResult.Fail("Parola değiştirilemedi. Lütfen daha sonra tekrar deneyin.");
            }
            return ServiceResult.Ok("Parolanız değiştirildi.");
        }

        [WebMethod(Description = "Bayi başvurusu oluşturur. Hesap, sistem yöneticisi onaylayana kadar pasif kalır.")]
        public ServiceResult RegisterDealer(string userName, string fullName, string email, string phone, string password, string businessName, string address)
        {
            userName = (userName ?? "").Trim();
            fullName = (fullName ?? "").Trim();
            email = (email ?? "").Trim();
            phone = (phone ?? "").Trim();
            businessName = (businessName ?? "").Trim();
            address = (address ?? "").Trim();

            if (!UserNamePattern.IsMatch(userName)) return ServiceResult.Fail("Kullanıcı adı 3-50 karakter olmalı; yalnızca harf, rakam, nokta, tire ve alt çizgi içerebilir.");
            if (fullName.Length < 2 || fullName.Length > 120) return ServiceResult.Fail("Ad soyad 2 ile 120 karakter arasında olmalıdır.");
            if (!IsValidEmail(email)) return ServiceResult.Fail("Geçerli bir e-posta adresi girin.");
            if (!PhonePattern.IsMatch(phone)) return ServiceResult.Fail("Geçerli bir telefon numarası girin.");
            if (businessName.Length < 2 || businessName.Length > 100) return ServiceResult.Fail("İşletme adı 2 ile 100 karakter arasında olmalıdır.");
            if (address.Length < 5 || address.Length > 200) return ServiceResult.Fail("Adres 5 ile 200 karakter arasında olmalıdır.");
            if (string.IsNullOrEmpty(password) || password.Length < 8 || password.Length > 128) return ServiceResult.Fail("Parola 8 ile 128 karakter arasında olmalıdır.");
            if (string.Equals(password, userName, StringComparison.OrdinalIgnoreCase)) return ServiceResult.Fail("Parola kullanıcı adıyla aynı olamaz.");

            string hash = PasswordHasher.HashPassword(password);
            try
            {
                IdRow row = QueryFirst<IdRow>(SQL_CONSTANTS.SP_REGISTER_DEALER, c =>
                {
                    c.Parameters.Add("@UserName", SqlDbType.NVarChar, 50).Value = userName;
                    c.Parameters.Add("@FullName", SqlDbType.NVarChar, 120).Value = fullName;
                    c.Parameters.Add("@Email", SqlDbType.NVarChar, 254).Value = email;
                    c.Parameters.Add("@Phone", SqlDbType.NVarChar, 30).Value = phone;
                    c.Parameters.Add("@PasswordHash", SqlDbType.NVarChar, 500).Value = hash;
                    c.Parameters.Add("@BusinessName", SqlDbType.NVarChar, 100).Value = businessName;
                    c.Parameters.Add("@Address", SqlDbType.NVarChar, 200).Value = address;
                }, r => new IdRow { Id = GetInt(r, "UserId") });
                return new ServiceResult { Success = true, Message = "Başvurunuz alındı. Hesabınız sistem yöneticisi onayladıktan sonra aktif olacaktır.", NewId = row == null ? (int?)null : row.Id };
            }
            catch (SqlException ex) { return ServiceResult.Fail(SqlUserMessage(ex, "Başvuru şu anda oluşturulamadı. Lütfen daha sonra tekrar deneyin.")); }
        }

        // =====================================================================
        //  BAYİ (BranchAdmin): müşteri, cihaz, servis kaydı
        // =====================================================================
        [WebMethod(Description = "Bayiye bağlı yeni müşteri oluşturur. Kullanıcı adı üretilir; geçici parola yalnızca bu yanıtta bir kez döner.")]
        public CredentialResult AddCustomer(string fullName, string email, string phone)
        {
            SessionInfo s = RequireSession("BranchAdmin");
            if (!s.BranchId.HasValue) return CredentialResult.Fail("Hesabınız bir bayiye bağlı değil.");

            fullName = (fullName ?? "").Trim();
            email = (email ?? "").Trim();
            phone = (phone ?? "").Trim();
            if (fullName.Length < 2 || fullName.Length > 120) return CredentialResult.Fail("Ad soyad 2 ile 120 karakter arasında olmalıdır.");
            if (!IsValidEmail(email)) return CredentialResult.Fail("Geçerli bir e-posta adresi girin.");
            if (!PhonePattern.IsMatch(phone)) return CredentialResult.Fail("Geçerli bir telefon numarası girin.");

            string temp = GenerateTempPassword();
            string hash = PasswordHasher.HashPassword(temp);
            string baseName = MakeUserNameBase(email);
            Random random = new Random(Guid.NewGuid().GetHashCode());

            for (int attempt = 0; attempt < 6; attempt++)
            {
                string candidate = attempt == 0 ? baseName : baseName + random.Next(10, 9999).ToString();
                if (candidate.Length > 50) candidate = candidate.Substring(0, 50);
                try
                {
                    IdRow row = QueryFirst<IdRow>(SQL_CONSTANTS.SP_ADD_CUSTOMER, c =>
                    {
                        c.Parameters.Add("@BranchId", SqlDbType.Int).Value = s.BranchId.Value;
                        c.Parameters.Add("@FullName", SqlDbType.NVarChar, 120).Value = fullName;
                        c.Parameters.Add("@Email", SqlDbType.NVarChar, 254).Value = email;
                        c.Parameters.Add("@Phone", SqlDbType.NVarChar, 30).Value = phone;
                        c.Parameters.Add("@UserName", SqlDbType.NVarChar, 50).Value = candidate;
                        c.Parameters.Add("@PasswordHash", SqlDbType.NVarChar, 500).Value = hash;
                    }, r => new IdRow { Id = Convert.ToInt32(r.GetValue(0)) });
                    return new CredentialResult { Success = true, Message = "Müşteri oluşturuldu.", UserId = row == null ? 0 : row.Id, UserName = candidate, TempPassword = temp };
                }
                catch (SqlException ex)
                {
                    if (ex.Number == 50006 || ex.Number == 2601 || ex.Number == 2627) continue; // kullanıcı adı çakıştı, yeniden dene
                    return CredentialResult.Fail(SqlUserMessage(ex, "Müşteri şu anda oluşturulamadı. Lütfen daha sonra tekrar deneyin."));
                }
            }
            return CredentialResult.Fail("Benzersiz kullanıcı adı üretilemedi. Lütfen tekrar deneyin.");
        }

        [WebMethod(Description = "Bayinin müşterilerini listeler.")]
        public List<AdminUser> GetBranchCustomers()
        {
            SessionInfo s = RequireSession("BranchAdmin");
            if (!s.BranchId.HasValue) return new List<AdminUser>();
            try { return QueryList<AdminUser>(SQL_CONSTANTS.SP_GET_BRANCH_CUSTOMERS, c => c.Parameters.Add("@BranchId", SqlDbType.Int).Value = s.BranchId.Value, MapAdminUser); }
            catch (SqlException ex) { throw DbFault(ex); }
        }

        [WebMethod(Description = "Bir müşterinin cihazlarını listeler (bayi kendi müşterisi, müşteri kendi cihazları).")]
        public List<Device> GetCustomerDevices(int customerUserId)
        {
            SessionInfo s = RequireSession();
            if (!CanAccessCustomer(s, customerUserId)) throw MakeFault("Bu müşterinin cihazlarına erişim yetkiniz yok.", false);
            try
            {
                return QueryList<Device>(SQL_CONSTANTS.SP_GET_CUSTOMER_DEVICES, c => c.Parameters.Add("@CustomerUserId", SqlDbType.Int).Value = customerUserId,
                    r => new Device
                    {
                        DeviceId = GetInt(r, "DeviceId"),
                        CustomerUserId = GetInt(r, "CustomerUserId"),
                        DeviceType = GetString(r, "DeviceType"),
                        Brand = GetString(r, "Brand"),
                        Model = GetString(r, "Model"),
                        SerialNumber = GetString(r, "SerialNumber"),
                        IMEI = GetString(r, "IMEI"),
                        CreatedAt = GetNullableDateTime(r, "CreatedAt")
                    });
            }
            catch (SqlException ex) { throw DbFault(ex); }
        }

        [WebMethod(Description = "Bayinin müşterisine yeni cihaz ekler. DeviceType: Phone veya Tablet.")]
        public ServiceResult AddDevice(int customerUserId, string deviceType, string brand, string model, string serialNumber, string imei)
        {
            SessionInfo s = RequireSession("BranchAdmin");
            if (!CanAccessCustomer(s, customerUserId)) return ServiceResult.Fail("Müşteri bulunamadı.");

            deviceType = (deviceType ?? "").Trim();
            brand = (brand ?? "").Trim();
            model = (model ?? "").Trim();
            serialNumber = (serialNumber ?? "").Trim();
            imei = (imei ?? "").Trim();
            if (Array.IndexOf(AllowedDeviceTypes, deviceType) < 0) return ServiceResult.Fail("Cihaz türü Phone veya Tablet olmalıdır.");
            if (brand.Length < 1 || brand.Length > 50) return ServiceResult.Fail("Marka 1 ile 50 karakter arasında olmalıdır.");
            if (model.Length < 1 || model.Length > 80) return ServiceResult.Fail("Model 1 ile 80 karakter arasında olmalıdır.");
            if (serialNumber.Length < 3 || serialNumber.Length > 60) return ServiceResult.Fail("Seri numarası 3 ile 60 karakter arasında olmalıdır.");
            if (imei.Length > 0 && !Regex.IsMatch(imei, "^[0-9]{8,20}$")) return ServiceResult.Fail("IMEI yalnızca rakamlardan oluşmalıdır (8-20 hane).");

            try
            {
                IdRow row = QueryFirst<IdRow>(SQL_CONSTANTS.SP_INSERT_DEVICE, c =>
                {
                    c.Parameters.Add("@CustomerUserId", SqlDbType.Int).Value = customerUserId;
                    c.Parameters.Add("@DeviceType", SqlDbType.NVarChar, 20).Value = deviceType;
                    c.Parameters.Add("@Brand", SqlDbType.NVarChar, 50).Value = brand;
                    c.Parameters.Add("@Model", SqlDbType.NVarChar, 80).Value = model;
                    c.Parameters.Add("@SerialNumber", SqlDbType.NVarChar, 60).Value = serialNumber;
                    c.Parameters.Add("@IMEI", SqlDbType.NVarChar, 20).Value = imei.Length == 0 ? (object)DBNull.Value : imei;
                }, r => new IdRow { Id = HasColumn(r, "DeviceId") ? GetInt(r, "DeviceId") : Convert.ToInt32(r.GetValue(0)) });
                return new ServiceResult { Success = true, Message = "Cihaz eklendi.", NewId = row == null ? (int?)null : row.Id };
            }
            catch (SqlException ex) { return ServiceResult.Fail(SqlUserMessage(ex, "Cihaz şu anda eklenemedi. Lütfen daha sonra tekrar deneyin.")); }
        }

        [WebMethod(Description = "Bayi için yeni servis kaydı (iş emri) açar.")]
        public ServiceResult CreateTicket(int deviceId, string problemDescription, DateTime? estimatedDeliveryAt)
        {
            SessionInfo s = RequireSession("BranchAdmin");
            if (!s.BranchId.HasValue) return ServiceResult.Fail("Hesabınız bir bayiye bağlı değil.");
            problemDescription = (problemDescription ?? "").Trim();
            if (problemDescription.Length < 5 || problemDescription.Length > 500) return ServiceResult.Fail("Arıza açıklaması 5 ile 500 karakter arasında olmalıdır.");

            try
            {
                IdRow owner = QueryFirst<IdRow>(SQL_CONSTANTS.SP_GET_DEVICE_OWNER,
                    c => c.Parameters.Add("@DeviceId", SqlDbType.Int).Value = deviceId,
                    r => new IdRow { Id = GetInt(r, "CustomerUserId") });
                if (owner == null || !CanAccessCustomer(s, owner.Id)) return ServiceResult.Fail("Cihaz bulunamadı.");

                IdRow row = QueryFirst<IdRow>(SQL_CONSTANTS.SP_INSERT_SERVICE_TICKET, c =>
                {
                    c.Parameters.Add("@DeviceId", SqlDbType.Int).Value = deviceId;
                    c.Parameters.Add("@BranchId", SqlDbType.Int).Value = s.BranchId.Value;
                    c.Parameters.Add("@CreatedByUserId", SqlDbType.Int).Value = s.UserId;
                    c.Parameters.Add("@ProblemDescription", SqlDbType.NVarChar, 500).Value = problemDescription;
                    c.Parameters.Add("@EstimatedDeliveryAt", SqlDbType.DateTime2).Value = estimatedDeliveryAt.HasValue ? (object)estimatedDeliveryAt.Value : DBNull.Value;
                }, r => new IdRow { Id = HasColumn(r, "TicketId") ? GetInt(r, "TicketId") : Convert.ToInt32(r.GetValue(0)), Text = GetString(r, "TicketNumber") });

                string no = (row != null && !string.IsNullOrEmpty(row.Text)) ? " (" + row.Text + ")" : "";
                return new ServiceResult { Success = true, Message = "Servis kaydı oluşturuldu" + no + ".", NewId = row == null ? (int?)null : row.Id };
            }
            catch (SqlException ex) { return ServiceResult.Fail(SqlUserMessage(ex, "Servis kaydı şu anda oluşturulamadı. Lütfen daha sonra tekrar deneyin.")); }
        }

        [WebMethod(Description = "Bayinin tüm servis kayıtlarını listeler.")]
        public List<ServiceTicket> GetBranchTickets()
        {
            SessionInfo s = RequireSession("BranchAdmin");
            if (!s.BranchId.HasValue) return new List<ServiceTicket>();
            try { return QueryList<ServiceTicket>(SQL_CONSTANTS.SP_GET_BRANCH_TICKETS, c => c.Parameters.Add("@BranchId", SqlDbType.Int).Value = s.BranchId.Value, MapTicket); }
            catch (SqlException ex) { throw DbFault(ex); }
        }

        [WebMethod(Description = "Servis kaydının durumunu, ilerleme yüzdesini, maliyetlerini, tahmini teslim tarihini ve notunu günceller.")]
        public ServiceResult UpdateTicketStatus(int ticketId, string newStatus, int progressPercent, decimal laborCost, decimal partsCost, DateTime? estimatedDeliveryAt, string technicianNotes)
        {
            SessionInfo s = RequireSession("BranchAdmin");
            if (!s.BranchId.HasValue) return ServiceResult.Fail("Hesabınız bir bayiye bağlı değil.");
            newStatus = (newStatus ?? "").Trim();
            technicianNotes = string.IsNullOrWhiteSpace(technicianNotes) ? null : technicianNotes.Trim();
            if (Array.IndexOf(AllowedStatuses, newStatus) < 0) return ServiceResult.Fail("Geçersiz durum.");
            if (progressPercent < 0 || progressPercent > 100) return ServiceResult.Fail("İlerleme 0-100 arasında olmalıdır.");
            if (laborCost < 0 || partsCost < 0 || laborCost > 10000000m || partsCost > 10000000m) return ServiceResult.Fail("Maliyet değerleri geçersiz.");
            if (technicianNotes != null && technicianNotes.Length > 2000) return ServiceResult.Fail("Not en fazla 2000 karakter olabilir.");

            try
            {
                IdRow access = QueryFirst<IdRow>(SQL_CONSTANTS.SP_GET_TICKET_ACCESS,
                    c => c.Parameters.Add("@TicketId", SqlDbType.BigInt).Value = (long)ticketId,
                    r => new IdRow { Id = GetInt(r, "BranchId"), Id2 = GetInt(r, "CustomerUserId") });
                if (access == null || access.Id != s.BranchId.Value) return ServiceResult.Fail("Servis kaydı bulunamadı.");

                Exec(SQL_CONSTANTS.SP_UPDATE_TICKET_STATUS, c =>
                {
                    c.Parameters.Add("@TicketId", SqlDbType.BigInt).Value = (long)ticketId;
                    c.Parameters.Add("@ChangedByUserId", SqlDbType.Int).Value = s.UserId;
                    c.Parameters.Add("@NewStatus", SqlDbType.NVarChar, 40).Value = newStatus;
                    c.Parameters.Add("@ProgressPercent", SqlDbType.TinyInt).Value = (byte)progressPercent;
                    SqlParameter labor = c.Parameters.Add("@LaborCost", SqlDbType.Decimal); labor.Precision = 12; labor.Scale = 2; labor.Value = laborCost;
                    SqlParameter parts = c.Parameters.Add("@PartsCost", SqlDbType.Decimal); parts.Precision = 12; parts.Scale = 2; parts.Value = partsCost;
                    c.Parameters.Add("@EstimatedDeliveryAt", SqlDbType.DateTime2).Value = estimatedDeliveryAt.HasValue ? (object)estimatedDeliveryAt.Value : DBNull.Value;
                    c.Parameters.Add("@TechnicianNotes", SqlDbType.NVarChar, 2000).Value = technicianNotes == null ? (object)DBNull.Value : technicianNotes;
                });
                return ServiceResult.Ok("Servis kaydı güncellendi.");
            }
            catch (SqlException ex) { return ServiceResult.Fail(SqlUserMessage(ex, "Servis kaydı şu anda güncellenemedi. Lütfen daha sonra tekrar deneyin.")); }
        }

        [WebMethod(Description = "Servis kaydının durum geçmişini getirir (bayi/yönetici: notlarla, müşteri: notsuz).")]
        public List<TicketHistoryItem> GetTicketHistory(int ticketId)
        {
            SessionInfo s = RequireSession();
            try
            {
                IdRow access = QueryFirst<IdRow>(SQL_CONSTANTS.SP_GET_TICKET_ACCESS,
                    c => c.Parameters.Add("@TicketId", SqlDbType.BigInt).Value = (long)ticketId,
                    r => new IdRow { Id = GetInt(r, "BranchId"), Id2 = GetInt(r, "CustomerUserId") });
                if (access == null) throw MakeFault("Servis kaydı bulunamadı.", false);

                bool allowed = s.RoleName == "SystemAdmin"
                    || (s.RoleName == "BranchAdmin" && s.BranchId.HasValue && s.BranchId.Value == access.Id)
                    || (s.RoleName == "Customer" && s.UserId == access.Id2);
                if (!allowed) throw MakeFault("Bu kayda erişim yetkiniz yok.", false);

                List<TicketHistoryItem> items = QueryList<TicketHistoryItem>(SQL_CONSTANTS.SP_GET_TICKET_HISTORY2,
                    c => c.Parameters.Add("@TicketId", SqlDbType.BigInt).Value = (long)ticketId,
                    r => new TicketHistoryItem
                    {
                        HistoryId = GetInt(r, "HistoryId"),
                        TicketId = GetInt(r, "TicketId"),
                        OldStatus = GetString(r, "OldStatus"),
                        NewStatus = GetString(r, "NewStatus"),
                        ProgressPercent = GetInt(r, "ProgressPercent"),
                        Note = GetString(r, "Note"),
                        ChangedByName = GetString(r, "ChangedByName"),
                        ChangedAt = GetNullableDateTime(r, "ChangedAt")
                    });
                if (s.RoleName == "Customer") foreach (TicketHistoryItem item in items) { item.Note = null; item.ChangedByName = null; }
                return items;
            }
            catch (SqlException ex) { throw DbFault(ex); }
        }

        // =====================================================================
        //  SİSTEM YÖNETİCİSİ
        // =====================================================================
        [WebMethod(Description = "Tüm kullanıcıları (müşteri, bayi, yönetici) listeler. Parola özeti DÖNMEZ.")]
        public List<AdminUser> AdminGetUsers()
        {
            RequireSession("SystemAdmin");
            try { return QueryList<AdminUser>(SQL_CONSTANTS.SP_ADMIN_GET_USERS, null, MapAdminUser); }
            catch (SqlException ex) { throw DbFault(ex); }
        }

        [WebMethod(Description = "Kullanıcıyı aktif/pasif yapar. Pasif yapılan kullanıcının açık oturumları kapatılır.")]
        public ServiceResult AdminSetUserActive(int userId, bool isActive)
        {
            SessionInfo s = RequireSession("SystemAdmin");
            if (userId == s.UserId && !isActive) return ServiceResult.Fail("Kendi hesabınızı pasif yapamazsınız.");
            try
            {
                Exec(SQL_CONSTANTS.SP_SET_USER_ACTIVE, c =>
                {
                    c.Parameters.Add("@UserId", SqlDbType.Int).Value = userId;
                    c.Parameters.Add("@IsActive", SqlDbType.Bit).Value = isActive;
                });
                return ServiceResult.Ok(isActive ? "Kullanıcı aktif edildi." : "Kullanıcı pasif edildi.");
            }
            catch (SqlException ex) { return ServiceResult.Fail(SqlUserMessage(ex, "İşlem şu anda tamamlanamadı.")); }
        }

        [WebMethod(Description = "Kullanıcı için rastgele geçici parola üretir. Kullanıcı ilk girişte parolasını değiştirmek zorundadır. Geçici parola yalnızca bu yanıtta bir kez döner.")]
        public CredentialResult AdminResetPassword(int userId)
        {
            SessionInfo s = RequireSession("SystemAdmin");
            if (userId == s.UserId) return CredentialResult.Fail("Kendi parolanızı 'Parolamı değiştir' ile değiştirin.");
            string temp = GenerateTempPassword();
            string hash = PasswordHasher.HashPassword(temp);
            try
            {
                Exec(SQL_CONSTANTS.SP_SET_PASSWORD, c =>
                {
                    c.Parameters.Add("@UserId", SqlDbType.Int).Value = userId;
                    c.Parameters.Add("@PasswordHash", SqlDbType.NVarChar, 500).Value = hash;
                    c.Parameters.Add("@MustChange", SqlDbType.Bit).Value = true;
                });
                Exec(SQL_CONSTANTS.SP_REVOKE_USER_SESSIONS, c =>
                {
                    c.Parameters.Add("@UserId", SqlDbType.Int).Value = userId;
                    c.Parameters.Add("@KeepTokenHash", SqlDbType.Binary, 32).Value = DBNull.Value;
                });
                return new CredentialResult { Success = true, Message = "Geçici parola oluşturuldu.", UserId = userId, TempPassword = temp };
            }
            catch (SqlException ex) { return CredentialResult.Fail(SqlUserMessage(ex, "Parola sıfırlanamadı. Lütfen daha sonra tekrar deneyin.")); }
        }

        [WebMethod(Description = "Bayi, yalnızca kendi müşterisi için geçici parola üretir.")]
        public CredentialResult BranchResetCustomerPassword(int customerUserId)
        {
            SessionInfo s = RequireSession("BranchAdmin");
            if (!CanAccessCustomer(s, customerUserId)) return CredentialResult.Fail("Bu müşteri sizin bayinize kayıtlı değil.");
            string temp = GenerateTempPassword();
            string hash = PasswordHasher.HashPassword(temp);
            try
            {
                Exec(SQL_CONSTANTS.SP_SET_PASSWORD, c =>
                {
                    c.Parameters.Add("@UserId", SqlDbType.Int).Value = customerUserId;
                    c.Parameters.Add("@PasswordHash", SqlDbType.NVarChar, 500).Value = hash;
                    c.Parameters.Add("@MustChange", SqlDbType.Bit).Value = true;
                });
                Exec(SQL_CONSTANTS.SP_REVOKE_USER_SESSIONS, c =>
                {
                    c.Parameters.Add("@UserId", SqlDbType.Int).Value = customerUserId;
                    c.Parameters.Add("@KeepTokenHash", SqlDbType.Binary, 32).Value = DBNull.Value;
                });
                return new CredentialResult { Success = true, Message = "Geçici parola oluşturuldu.", UserId = customerUserId, TempPassword = temp };
            }
            catch (SqlException ex) { return CredentialResult.Fail(SqlUserMessage(ex, "Parola sıfırlanamadı.")); }
        }

        private static User MapUser(SqlDataReader reader)
        {
            return new User
            {
                UserId = GetInt(reader, "UserId"),
                RoleId = GetInt(reader, "RoleId"),
                RoleName = GetString(reader, "RoleName"),
                BranchId = GetNullableInt(reader, "BranchId"),
                FullName = GetString(reader, "FullName"),
                Email = GetString(reader, "Email"),
                Phone = GetString(reader, "Phone"),
                IsActive = GetBool(reader, "IsActive"),
                CreatedAt = GetNullableDateTime(reader, "CreatedAt")
            };
        }

        private static ServiceTicket MapTicket(SqlDataReader reader)
        {
            return new ServiceTicket
            {
                TicketId = GetInt(reader, "TicketId"),
                TicketNumber = GetString(reader, "TicketNumber"),
                DeviceId = GetInt(reader, "DeviceId"),
                DeviceType = GetString(reader, "DeviceType"),
                Brand = GetString(reader, "Brand"),
                Model = GetString(reader, "Model"),
                BranchId = GetInt(reader, "BranchId"),
                BranchName = GetString(reader, "BranchName"),
                CreatedByUserId = GetInt(reader, "CreatedByUserId"),
                AssignedTechnicianUserId = GetNullableInt(reader, "AssignedTechnicianUserId"),
                ProblemDescription = GetString(reader, "ProblemDescription"),
                CurrentStatus = GetString(reader, "CurrentStatus"),
                ProgressPercent = GetInt(reader, "ProgressPercent"),
                EstimatedDeliveryAt = GetNullableDateTime(reader, "EstimatedDeliveryAt"),
                LaborCost = GetDecimal(reader, "LaborCost"),
                PartsCost = GetDecimal(reader, "PartsCost"),
                TotalCost = GetDecimal(reader, "TotalCost"),
                TechnicianNotes = GetString(reader, "TechnicianNotes"),
                CreatedAt = GetNullableDateTime(reader, "CreatedAt"),
                UpdatedAt = GetNullableDateTime(reader, "UpdatedAt"),
                CustomerUserId = GetInt(reader, "CustomerUserId"),
                CustomerName = GetString(reader, "CustomerName")
            };
        }

        private static bool HasColumn(IDataRecord r, string name)
        {
            for (int i = 0; i < r.FieldCount; i++)
                if (string.Equals(r.GetName(i), name, StringComparison.OrdinalIgnoreCase)) return true;
            return false;
        }

        private static string GetString(IDataRecord r, string name)
        {
            return HasColumn(r, name) && r[name] != DBNull.Value ? Convert.ToString(r[name]) : null;
        }

        private static int GetInt(IDataRecord r, string name)
        {
            return HasColumn(r, name) && r[name] != DBNull.Value ? Convert.ToInt32(r[name]) : 0;
        }

        private static int? GetNullableInt(IDataRecord r, string name)
        {
            return HasColumn(r, name) && r[name] != DBNull.Value ? (int?)Convert.ToInt32(r[name]) : null;
        }

        private static bool GetBool(IDataRecord r, string name)
        {
            return HasColumn(r, name) && r[name] != DBNull.Value && Convert.ToBoolean(r[name]);
        }

        private static decimal GetDecimal(IDataRecord r, string name)
        {
            return HasColumn(r, name) && r[name] != DBNull.Value ? Convert.ToDecimal(r[name]) : 0m;
        }

        private static DateTime? GetNullableDateTime(IDataRecord r, string name)
        {
            return HasColumn(r, name) && r[name] != DBNull.Value ? (DateTime?)Convert.ToDateTime(r[name]) : null;
        }
    }
}
