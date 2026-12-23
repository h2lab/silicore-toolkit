# Common STM32 peripheral sequences

These are register-name patterns for analysis triage, not a substitute for the
reference manual of the exact part. CMSIS-SVD variants use different register
names and layouts, and the static provider may omit or misclassify accesses.

| Candidate role | Useful register evidence |
|---|---|
| Clock enable | Writes to an RCC `*ENR*` register. The observed access alone does not establish which gate bit changed. |
| GPIO configuration | Writes to `MODER` together with one or more of `OTYPER`, `OSPEEDR`, `PUPDR`, `AFRL` or `AFRH`. |
| UART/USART setup | Writes to control registers such as `CR1`/`CR2`/`CR3` and a baud-rate candidate such as `BRR`. |
| SPI setup | Writes to SPI control-register candidates, commonly `CR1` and `CR2`. |
| I2C setup | Writes to I2C control/timing candidates such as `CR1`, `CR2` or `TIMINGR`. |
| DMA setup | Writes to control, transfer-count and source/destination address candidates such as `SxCR`, `NDTR`, `PAR` and `M0AR`, or family-specific equivalents. |

A sequence spread across multiple functions, hidden behind helper calls or
observed only in a subset of basic blocks may not satisfy these patterns.
Conversely, register-name matches can be coincidental. Check the SVD against
the exact device and use retrieved manufacturer documentation before making a
device-specific claim or applying a suggested function name.
