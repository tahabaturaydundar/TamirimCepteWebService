# CihazServis.WebService

Klasik ASP.NET Web Service (ASMX), .NET Framework 4.8 ve SQL Server için başlangıç projesi.

## Proje yapısı

- `Classes/SQL_CONSTANTS.cs`: connection string adı ve stored procedure sabitleri
- `Classes/SqlDb.cs`: SQL bağlantısı ve stored procedure komutu oluşturma
- `Models/`: User, Branch, Device, ServiceTicket ve ServiceResult modelleri
- `Service.asmx`: ASMX servis uç noktası
- `Service.asmx.cs`: WebMethod'lar
- `Web.config`: SQL Server connection string

## Visual Studio'da çalıştırma

1. ZIP'i bir klasöre çıkarın.
2. `CihazServis.WebService.sln` dosyasını Visual Studio 2022 ile açın.
3. Visual Studio Installer üzerinden **ASP.NET and web development** iş yükünün ve .NET Framework 4.8 Developer Pack'in kurulu olduğundan emin olun.
4. `Web.config` içindeki `Data Source=.\SQLEXPRESS` değerini SSMS'te bağlandığınız sunucu adıyla eşleştirin. Örneğin yerel varsayılan instance `localhost`, Express ise çoğunlukla `.\SQLEXPRESS` olabilir.
5. Çözüm'e sağ tıklayıp **Restore NuGet Packages** gerekirse çalıştırın. Bu projede harici NuGet paketi yoktur.
6. `CihazServis.WebService` projesini **Set as Startup Project** yapın.
7. `Service.asmx` dosyasına sağ tıklayın ve **Set as Start Page** seçin.
8. `Ctrl+Shift+B` ile derleyin, sonra `F5` ile başlatın.
9. Açılan sayfada `Service.asmx` servis metotları listelenmelidir. `Ping` metodunu seçip **Invoke** ile bağlantıdan bağımsız olarak servisin ayağa kalktığını kontrol edin.

## Önemli notlar

- Bu ortamda Visual Studio/IIS Express ve sizin SQL Server instance'ınız bulunmadığından, proje sizin bilgisayarınızda gerçekten başlatılıp test edilmiş değildir. Proje klasik ASMX yapısında hazırlanmıştır; yerel sunucu adı ve kurulumunuza göre yapılandırma gerekir.
- SQL kullanan metotlar, önceki SQL scriptlerindeki stored procedure isimleri ve kolonlarla uyumlu olacak şekilde hazırlanmıştır. Stored procedure'lerin oluşturulmuş olması gerekir.
- Bu başlangıç iskeleti üretim güvenliği için hazır değildir. `GetCustomerTickets(int customerUserId)` gibi metotlarda kimlik doğrulama ve sunucu tarafı yetkilendirme eklenmeden kullanıcı kimliği istemciden güvenilir kabul edilmemelidir. Parolalar düz metin saklanmamalı, güvenli bir password-hashing yöntemi kullanılmalıdır.
- `InsertUser` metodu SQL hatasını geliştirme kolaylığı için mesaj olarak döndürür; gerçek ortamda ayrıntılı SQL hata mesajları istemciye gönderilmemelidir.
