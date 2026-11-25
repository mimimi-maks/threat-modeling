# {tm.name}

## Описание системы

{tm.description}

{tm.assumptions:if:

| Допущения |
|-----------|
{tm.assumptions:repeat:|{{item}}|
}
}

## Диаграмма потоков данных (DFD)

![DFD](dfd.png)

## Потоки данных

| № | Поток | Откуда | Куда | Протокол | Порт |
|:-:|:------|:-------|:-----|:--------:|:----:|
{dataflows:repeat:|{{item.order}}|{{item.name}}|{{item.source.name}}|{{item.sink.name}}|{{item.protocol}}|{{item.dstPort}}|
}

## Словарь данных

| Данные | Описание | Классификация |
|:-------|:---------|:-------------:|
{data:repeat:|{{item.name}}|{{item.description}}|{{item.classification.name}}|
}

## Выявленные угрозы

| № | ID | Угроза | Элемент | Критичность |
|:-:|:--:|:-------|:--------|:-----------:|
{findings:repeat:|{{item.id}}|{{item:call:getThreatId}}|{{item:call:getFindingDescription}}|{{item:call:getFindingTarget}}|{{item:call:getFindingSeverity}}|
}

## Подробности по угрозам

{findings:repeat:
<details>
  <summary>{{item.id}}. {{item:call:getThreatId}} – {{item:call:getFindingDescription}} ({{item:call:getFindingTarget}})</summary>

**Критичность:** {{item:call:getFindingSeverity}}

**Пример:** {{item:call:getFindingExample}}

**Меры защиты:** {{item:call:getFindingMitigations}}

**Ссылки:** {{item:call:getFindingReferences}}

</details>
}
