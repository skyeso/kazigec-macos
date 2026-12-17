# Kazıgeç

macOS için uygulama kaldırma ve kalıntı inceleme aracı. v0.3.1 paketi Apple Silicon ve macOS 12 veya üzeri içindir.

```bash
brew tap skyeso/tap && brew install --cask skyeso/tap/kazigec
```

- **Uygulama Kaldır** seçilen uygulamayı ve ilişkili dosyaları tarar.
- **Oturum Açma Öğeleri** servislerin çalışma durumunu gösterir. Kalıntı işareti tahminidir. Silmeden önce kayıt yollarını kontrol edin.
- **Kalıntı Bul** şüpheli servislerden yola çıkar veya uygulama ve üretici adına göre arama yapar. Silmek istediğiniz öğeleri işaretleyin ve **Seçilenleri Sil** düğmesine basın. Eşleşen klasörleri başka uygulamalar da kullanabilir. Onaylamadan önce yolları kontrol edin.

Kaynak koddan derlemek için Xcode Command Line Tools kurulu bir Mac’te `zsh build.sh` çalıştırın.
