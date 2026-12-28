#include <stdio.h>
#include "esp_log.h"
#include "esp_secure_boot.h"
#include "esp_flash_encrypt.h"

static const char *TAG = "esp_fusecheck_ref";

void app_main(void)
{
    bool sb = esp_secure_boot_enabled();
    bool fe = esp_flash_encryption_enabled();

    ESP_LOGI(TAG, "ESP_FUSECHECK_BOOT_OK secure_boot=%d flash_encryption=%d", sb ? 1 : 0, fe ? 1 : 0);
}
