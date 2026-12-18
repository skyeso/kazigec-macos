# Kazıgeç

macOS için uygulama kaldırma ve kalıntı inceleme aracı. v0.3.6 paketi Apple Silicon ve macOS 12 veya üzeri içindir.

```bash
brew tap skyeso/tap && brew install --cask skyeso/tap/kazigec
```

- **Uygulama Kaldır** seçilen uygulamayı ve ilişkili dosyaları tek listede gösterir. Paylaşılabilecek eşleşmeleri inceleyip seçimleri değiştirin. Çift tıklayarak dosyayı Finder’da açabilirsiniz. Onay ekranında tüm seçili yollar ve işlemler gösterilir. Salt okunur servis ayarları silinmez.
- **Oturum Açma Öğeleri** oturumda açılan uygulamaları, gömülü yardımcıları ve servislerin çalışma durumunu gösterir. Gömülü bir yardımcı her zaman etkin değildir. Ek macOS kayıtlarını okumak için yönetici izni gerekebilir. Kalıntı işareti tahminidir. Silmeden önce kayıt yollarını kontrol edin.
- **Kalıntı Bul** şüpheli servislerden yola çıkar veya uygulama ve üretici adına göre arama yapar. Silmek istediğiniz öğeleri işaretleyin ve **Seçilenleri Sil** düğmesine basın. Eşleşen klasörleri başka uygulamalar da kullanabilir. Onaylamadan önce yolları kontrol edin.

**Derin doğrulama** kaldırmadan sonra otomatik çalışır. Onaylanan kullanıcı dosyaları ve uygulama kimliğine ait yeniden oluşan önbellek, günlük, tercih ve oturum verileri için bir ek temizlik yapar. Seçilmeyenler korunur. Yeniden yönetici izni gerektiren, erişilemeyen veya paylaşılan kayıtlar raporlanır.

Kaynak koddan derlemek için Xcode Command Line Tools kurulu bir Mac’te `zsh build.sh` çalıştırın.

### v0.3.6 kaldırma kapsamı

Kazıgeç desteklenen oturum açma kayıtlarını, yardımcı uygulama izinlerini ve yalnızca hedef uygulamayı doğrudan çalıştıran kullanıcı cron görevlerini denetler. Uygun tek uygulamalı Homebrew cask paketlerini Homebrew üzerinden kaldırır. Özel kaldırma komutları gereken paketlerde otomatik işlem engellenir.

Anahtar Zinciri parolaları, kişisel VPN ayarları ve ortak veri içerebilecek konumlar korunur. Sistem uzantılarının durumunu macOS yönetir. İşlem sonrasında raporu inceleyin. Tüm geçmiş kayıtlarının silinmesi garanti edilmez.
